//! Resident keys on their own locked page (plan Q18: `mlock` /
//! `VirtualLock`). Each unlocked vault's key gets one page-aligned page,
//! locked so it isn't written to swap or a hibernation file, zeroed and
//! unlocked when the vault locks.
//!
//! One page per key because page locks aren't counted: unlocking any range
//! of a page unlocks the whole page, so two keys sharing a page would
//! unlock each other. A handful of vaults costs a handful of pages.
//!
//! Locking is best effort: if the OS refuses (locked-memory limit), the key
//! still lives on its own page and is still zeroed on drop.

use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::ptr::NonNull;

use murmurvault_core::keys::{Key32, KEY_LEN};

pub struct LockedKey {
    page: NonNull<Key32>,
    layout: Layout,
    locked: bool,
}

// SAFETY: LockedKey owns its page exclusively (like a Box<Key32>); Key32 is
// plain bytes.
unsafe impl Send for LockedKey {}
// SAFETY: shared access only reads the key through `&Key32`.
unsafe impl Sync for LockedKey {}

impl std::fmt::Debug for LockedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LockedKey(..)")
    }
}

// The page is filled byte by byte and then read as a `Key32`: it must be
// exactly its 32 bytes (a single `[u8; 32]` field, no padding).
const _: () = assert!(std::mem::size_of::<Key32>() == KEY_LEN && std::mem::align_of::<Key32>() == 1);

impl LockedKey {
    /// Copy `key` onto a fresh locked page, straight from the caller's
    /// bytes: no intermediate copy (a move of a `Key32` leaves its old
    /// bytes behind, unwiped, wherever it moved from). The caller keeps
    /// `key` and drops it where it lies, which zeroes it there.
    pub fn copy_of(key: &Key32) -> Self {
        let size = page_size();
        let layout = Layout::from_size_align(size, size).expect("page layout");
        // SAFETY: non-zero size, power-of-two alignment.
        let raw = unsafe { alloc_zeroed(layout) };
        let Some(raw) = NonNull::new(raw) else {
            std::alloc::handle_alloc_error(layout);
        };
        // Locked before the key is in it.
        let locked = os::lock(raw.as_ptr(), size);
        // SAFETY: the page is at least 32 bytes, ours, and doesn't overlap
        // `key`; zeroed memory of `Key32`'s size and alignment 1 (checked
        // above) is already a valid `Key32`, so pointer-to-pointer copying
        // its bytes keeps it valid.
        unsafe { std::ptr::copy_nonoverlapping(key.expose().as_ptr(), raw.as_ptr(), KEY_LEN) };
        Self {
            page: raw.cast::<Key32>(),
            layout,
            locked,
        }
    }

    /// Tests' shorthand. Not for real keys: the move into the argument
    /// leaves a copy in the caller's frame.
    #[cfg(test)]
    pub fn new(key: Key32) -> Self {
        Self::copy_of(&key)
    }

    pub fn key(&self) -> &Key32 {
        // SAFETY: initialised in `new`, freed only in `drop`.
        unsafe { self.page.as_ref() }
    }

    /// Whether the OS accepted the lock (diagnostics).
    pub fn is_locked(&self) -> bool {
        self.locked
    }
}

impl Drop for LockedKey {
    fn drop(&mut self) {
        let raw = self.page.as_ptr().cast::<u8>();
        // SAFETY: the Key32 written in `new`; dropping it zeroes it.
        unsafe { std::ptr::drop_in_place(self.page.as_ptr()) };
        if self.locked {
            os::unlock(raw, self.layout.size());
        }
        // SAFETY: allocated in `new` with this layout.
        unsafe { dealloc(raw, self.layout) };
    }
}

/// How much of the stack [`wipe_stack`] overwrites: well beyond what the
/// key derivations and record decryption below it use, debug builds
/// included.
const STACK_WIPE: usize = 64 * 1024;

/// Overwrite the stack below the caller's frame with zeros. Moving a value
/// leaves its old bytes behind wherever it moved from, unwiped (Rust drops
/// only the final copy), and the crypto calls leave keys and plaintext in
/// their frames. Work done in callees (`#[inline(never)]` where it matters)
/// is below the caller's frame once they return, so calling this then
/// wipes whatever they left.
#[inline(never)]
pub fn wipe_stack() {
    let mut scratch = [0u8; STACK_WIPE];
    // Volatile writes: never optimised away.
    zeroize::Zeroize::zeroize(&mut scratch[..]);
    std::hint::black_box(&scratch);
}

fn page_size() -> usize {
    static SIZE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *SIZE.get_or_init(|| os::page_size().max(4096))
}

#[cfg(unix)]
mod os {
    pub fn page_size() -> usize {
        // SAFETY: sysconf has no preconditions.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(size).unwrap_or(4096)
    }

    pub fn lock(ptr: *mut u8, len: usize) -> bool {
        // SAFETY: a live allocation of `len` bytes owned by the caller.
        unsafe { libc::mlock(ptr.cast(), len) == 0 }
    }

    pub fn unlock(ptr: *mut u8, len: usize) {
        // SAFETY: as in `lock`.
        unsafe {
            libc::munlock(ptr.cast(), len);
        }
    }
}

#[cfg(windows)]
mod os {
    use windows::Win32::System::Memory::{VirtualLock, VirtualUnlock};
    use windows::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

    pub fn page_size() -> usize {
        let mut info = SYSTEM_INFO::default();
        // SAFETY: writes into `info`.
        unsafe { GetSystemInfo(&mut info) };
        info.dwPageSize as usize
    }

    pub fn lock(ptr: *mut u8, len: usize) -> bool {
        // SAFETY: a live allocation of `len` bytes owned by the caller.
        unsafe { VirtualLock(ptr.cast(), len).is_ok() }
    }

    pub fn unlock(ptr: *mut u8, len: usize) {
        // SAFETY: as in `lock`.
        unsafe {
            let _ = VirtualUnlock(ptr.cast(), len);
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod os {
    pub fn page_size() -> usize {
        4096
    }
    pub fn lock(_: *mut u8, _: usize) -> bool {
        false
    }
    pub fn unlock(_: *mut u8, _: usize) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_key_on_its_own_locked_page() {
        let a = LockedKey::new(Key32::from_bytes([7; 32]));
        let b = LockedKey::new(Key32::from_bytes([9; 32]));
        assert_eq!(a.key().expose(), &[7; 32]);
        assert_eq!(b.key().expose(), &[9; 32]);
        let (pa, pb) = (a.page.as_ptr() as usize, b.page.as_ptr() as usize);
        assert_eq!(pa % page_size(), 0);
        assert_ne!(pa / page_size(), pb / page_size());
        // CI runners and dev machines allow a few locked pages.
        assert!(a.is_locked());
        drop(a);
        assert_eq!(b.key().expose(), &[9; 32]);
    }
}
