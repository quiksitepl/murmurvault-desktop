# Microsoft Store listing

Text to paste into Partner Center → MurmurVault (`9P5RKQ41XW0K`) → the
submission's **Store listings**, one per language. The package declares
en-us, pl-pl and de-de (`msix/Package.appxmanifest`), so Partner Center
expects a listing for each of them.

The limits in brackets are Partner Center's. Keep the three languages
saying the same thing; the German uses "du", as the app does.

Screenshots (at least one, 1366×768 or larger) and the age rating
questionnaire are done in Partner Center by hand.

## Shared fields (same in every language)

| Field | Value |
| --- | --- |
| Product name | MurmurVault |
| Privacy policy URL | https://murmurvault.com/privacy |
| Website | https://murmurvault.com |
| Support contact info | https://murmurvault.com |
| Copyright and trademark info [200] | © 2026 Patryk Imioła. GPL-3.0-only. |
| Additional license terms | GPL-3.0-only. Source: https://github.com/quiksitepl/murmurvault-desktop |
| Category | Utilities & tools → Security (or Productivity, if Security isn't offered) |
| System requirements | Windows 10 version 22H2 or Windows 11; x64 or ARM64 |

### Restricted capability: `runFullTrust` (submission → Properties)

Partner Center asks why the package needs `runFullTrust`. Answer, in
English:

> MurmurVault is a Win32 desktop app (Tauri, packaged as MSIX) and runs as a
> full-trust process. It needs full trust to:
> 1. type a saved login into the window you were using (auto-type, via
>    SendInput), on a global keyboard shortcut you choose;
> 2. register those global shortcuts;
> 3. unlock vaults with passkeys and Windows Hello through webauthn.dll and
>    the Windows Hello APIs;
> 4. mark copied secrets as sensitive, so they stay out of clipboard history
>    and cloud clipboard;
> 5. hide its windows from screen capture.
>
> It only types when you press the shortcut or choose an entry, and only
> into the window that was in front. It doesn't install drivers or
> services, or run anything else.

## English (en-us)

**Description** [10,000]

> MurmurVault keeps your passwords, recovery codes, API keys and notes in
> vaults that are encrypted on your device before anything is sent. The
> server only ever stores ciphertext: it can't read your secrets, and
> neither can anyone who gets hold of it.
>
> This is the desktop app for your MurmurVault account. Sign in through
> your browser, unlock a vault with its passphrase, a passkey or Windows
> Hello, and your secrets are a keystroke away:
>
> • Auto-type: press Ctrl+Win+A in a login form, and MurmurVault types the
>   matching username and password for you. In browsers it matches the
>   page's address, not its title, so a look-alike page doesn't get your
>   login.
> • Search palette: press Ctrl+Win+K anywhere to find an entry, then type it
>   or copy it.
> • Copied values stay out of clipboard history and are cleared after a
>   time you choose.
> • Private and team vaults, several unlocked at once, each locking after
>   its own idle time and whenever you lock your PC.
> • Works offline with the vaults already on this PC.
> • Top secrets need an email code and a passkey to reveal.
> • The app's windows stay hidden from screenshots and screen sharing.
>
> Keys never leave the app's core and are never stored in plain form.
> There is no recovery: if you forget every passphrase and lose every
> passkey, nobody can open your vaults, us included.
>
> Requires a MurmurVault account (murmurvault.com). Vaults, teams and
> account settings are managed on the web.
>
> MurmurVault is open source (GPL-3.0).

**Short description** [1,000]

> Your secrets. Our ignorance. The desktop app for MurmurVault, the
> end-to-end encrypted secret vault: auto-type logins, find any secret with
> a shortcut, and unlock with Windows Hello.

**What's new in this version** [1,500]

> First release of MurmurVault for Windows.

**Product features** [20 × 200]

1. End-to-end encrypted: the server stores ciphertext only
2. Auto-type logins with Ctrl+Win+A, matched by the page's address in browsers
3. Search palette on Ctrl+Win+K, from any app
4. Unlock with a passphrase, a passkey or Windows Hello
5. Private and team vaults, several unlocked at once
6. Copied secrets stay out of clipboard history and are cleared automatically
7. Works offline with the vaults already on this PC
8. Hidden from screenshots and screen sharing
9. Open source (GPL-3.0)

**Search terms** [7 × 30, 21 words in total]

1. password manager
2. secret vault
3. end-to-end encryption
4. auto-type
5. passkey
6. Windows Hello
7. team passwords

## Polski (pl-pl)

**Opis**

> MurmurVault przechowuje hasła, kody odzyskiwania, klucze API i notatki w
> sejfach, które są szyfrowane na Twoim urządzeniu, zanim cokolwiek
> zostanie wysłane. Serwer przechowuje wyłącznie szyfrogramy: nie może
> odczytać Twoich sekretów, nie odczyta ich też nikt, kto go przejmie.
>
> To aplikacja na komputer do Twojego konta MurmurVault. Zaloguj się
> przez przeglądarkę, odblokuj sejf frazą dostępu, kluczem dostępu lub
> Windows Hello, a Twoje sekrety będą o jeden skrót klawiszowy od Ciebie:
>
> • Autowpisywanie: naciśnij Ctrl+Win+A w formularzu logowania, a
>   MurmurVault wpisze pasującą nazwę użytkownika i hasło. W przeglądarkach
>   dopasowuje adres strony, a nie jej tytuł, więc podszywająca się strona
>   nie dostanie Twojego loginu.
> • Paleta wyszukiwania: naciśnij Ctrl+Win+K w dowolnym miejscu, aby
>   znaleźć wpis, a potem go wpisać lub skopiować.
> • Skopiowane wartości nie trafiają do historii schowka i są czyszczone po
>   wybranym czasie.
> • Sejfy prywatne i zespołowe, kilka odblokowanych naraz. Każdy blokuje
>   się po swoim czasie bezczynności i zawsze, gdy zablokujesz komputer.
> • Działa offline z sejfami, które są już na tym komputerze.
> • Odsłonięcie sekretu top wymaga kodu z e-maila i klucza dostępu.
> • Okna są ukryte przed zrzutami ekranu i udostępnianiem ekranu.
>
> Klucze nigdy nie opuszczają rdzenia aplikacji i nigdy nie są zapisywane
> w postaci jawnej. Nie ma odzyskiwania: jeśli zapomnisz wszystkich fraz
> dostępu i stracisz wszystkie klucze dostępu, nikt nie otworzy Twoich
> sejfów, nawet my.
>
> Wymaga konta MurmurVault (murmurvault.com). Sejfami, zespołami i
> ustawieniami konta zarządzasz w przeglądarce.
>
> MurmurVault jest open source (GPL-3.0).

**Krótki opis**

> Twoje sekrety. Nasza niewiedza. Aplikacja na komputer do MurmurVault,
> sejfu na sekrety szyfrowanego end-to-end: autowpisywanie loginów,
> dowolny sekret pod skrótem klawiszowym i odblokowanie przez Windows
> Hello.

**Co nowego w tej wersji**

> Pierwsze wydanie MurmurVault dla Windows.

**Funkcje produktu**

1. Szyfrowanie end-to-end: serwer przechowuje tylko szyfrogramy
2. Autowpisywanie loginów skrótem Ctrl+Win+A, w przeglądarkach według adresu strony
3. Paleta wyszukiwania pod Ctrl+Win+K, z każdej aplikacji
4. Odblokowanie frazą dostępu, kluczem dostępu lub Windows Hello
5. Sejfy prywatne i zespołowe, kilka odblokowanych naraz
6. Skopiowane sekrety nie trafiają do historii schowka i są czyszczone automatycznie
7. Działa offline z sejfami, które są już na tym komputerze
8. Ukryta przed zrzutami ekranu i udostępnianiem ekranu
9. Open source (GPL-3.0)

**Terminy wyszukiwania**

1. menedżer haseł
2. sejf na hasła
3. szyfrowanie end-to-end
4. autowpisywanie
5. klucz dostępu
6. Windows Hello
7. hasła zespołowe

## Deutsch (de-de)

**Beschreibung**

> MurmurVault bewahrt deine Passwörter, Wiederherstellungscodes,
> API-Schlüssel und Notizen in Tresoren auf, die auf deinem Gerät
> verschlüsselt werden, bevor irgendetwas gesendet wird. Der Server
> speichert nur Chiffretext: Er kann deine Geheimnisse nicht lesen, und
> auch sonst niemand, der ihn in die Hände bekommt.
>
> Das ist die Desktop-App für dein MurmurVault-Konto. Melde dich über
> deinen Browser an, entsperre einen Tresor mit seiner Passphrase, einem
> Passkey oder Windows Hello, und deine Geheimnisse sind nur einen
> Tastendruck entfernt:
>
> • Auto-Type: Drücke Strg+Win+A in einem Anmeldeformular, und MurmurVault
>   tippt den passenden Benutzernamen und das Passwort für dich ein. In
>   Browsern vergleicht es die Adresse der Seite, nicht ihren Titel. So
>   bekommt eine nachgemachte Seite deine Anmeldedaten nicht.
> • Suchpalette: Drücke überall Strg+Win+K, um einen Eintrag zu finden, und
>   tippe oder kopiere ihn.
> • Kopierte Werte landen nicht im Zwischenablageverlauf und werden nach
>   einer Zeit gelöscht, die du festlegst.
> • Private und Team-Tresore, mehrere gleichzeitig entsperrt. Jeder sperrt
>   sich nach seiner eigenen Leerlaufzeit und immer, wenn du deinen PC
>   sperrst.
> • Funktioniert offline mit den Tresoren, die schon auf diesem PC sind.
> • Top-Geheimnisse brauchen zum Freigeben einen E-Mail-Code und einen
>   Passkey.
> • Die Fenster sind vor Screenshots und Bildschirmfreigaben verborgen.
>
> Schlüssel verlassen nie den Kern der App und werden nie im Klartext
> gespeichert. Es gibt keine Wiederherstellung: Wenn du alle Passphrasen
> vergisst und alle Passkeys verlierst, kann niemand deine Tresore öffnen,
> auch wir nicht.
>
> Erfordert ein MurmurVault-Konto (murmurvault.com). Tresore, Teams und
> Kontoeinstellungen verwaltest du im Web.
>
> MurmurVault ist Open Source (GPL-3.0).

**Kurzbeschreibung**

> Deine Geheimnisse. Unsere Unkenntnis. Die Desktop-App für MurmurVault,
> den Ende-zu-Ende-verschlüsselten Geheimnis-Tresor: Anmeldedaten per
> Auto-Type eintippen, jedes Geheimnis per Tastenkürzel finden und mit
> Windows Hello entsperren.

**Neuerungen in dieser Version**

> Erste Version von MurmurVault für Windows.

**Produktfunktionen**

1. Ende-zu-Ende-verschlüsselt: Der Server speichert nur Chiffretext
2. Anmeldedaten per Auto-Type mit Strg+Win+A, in Browsern nach der Adresse der Seite
3. Suchpalette mit Strg+Win+K, aus jeder App
4. Entsperren mit Passphrase, Passkey oder Windows Hello
5. Private und Team-Tresore, mehrere gleichzeitig entsperrt
6. Kopierte Geheimnisse landen nicht im Zwischenablageverlauf und werden automatisch gelöscht
7. Funktioniert offline mit den Tresoren, die schon auf diesem PC sind
8. Vor Screenshots und Bildschirmfreigaben verborgen
9. Open Source (GPL-3.0)

**Suchbegriffe**

1. Passwort-Manager
2. Passwort-Tresor
3. Ende-zu-Ende-Verschlüsselung
4. Auto-Type
5. Passkey
6. Windows Hello
7. Team-Passwörter
