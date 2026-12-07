//! M0 probe: type a Unicode string into the focused field.
//!
//!   cargo run -p murmurvault-input --example autotype_probe -- status
//!   cargo run -p murmurvault-input --example autotype_probe -- prompt
//!   cargo run -p murmurvault-input --example autotype_probe -- type [--delay-ms N] [--expect-pid PID] [--enter] TEXT
//!
//! `--expect-pid` aborts unless the captured foreground app is that process,
//! so the probe never types into the wrong window.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use murmurvault_input::autotype::{self, Options, Step};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("status") => println!("{:?}", autotype::status()),
        Some("prompt") => println!("trusted={}", autotype::request_permission()),
        Some("type") => {
            let mut delay = 0u64;
            let mut expect_pid: Option<i32> = None;
            let mut enter = false;
            let mut text = None;
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--delay-ms" => delay = it.next().and_then(|v| v.parse().ok()).expect("--delay-ms N"),
                    "--expect-pid" => expect_pid = it.next().and_then(|v| v.parse().ok()),
                    "--enter" => enter = true,
                    t => text = Some(t.to_string()),
                }
            }
            let text = text.expect("TEXT");
            std::thread::sleep(Duration::from_millis(delay));
            let target = match autotype::capture_target() {
                Ok(t) => t,
                Err(e) => {
                    println!("error: {e:?}");
                    std::process::exit(2);
                }
            };
            if let Some(pid) = expect_pid {
                if target.info.pid != pid {
                    println!("error: unexpected target pid {}", target.info.pid);
                    std::process::exit(3);
                }
            }
            let mut steps = vec![Step::Text(&text)];
            if enter {
                steps.push(Step::Enter);
            }
            match autotype::type_sequence(&target, &steps, Options::default(), &|| true) {
                Ok(r) => println!("ok: {r:?}"),
                Err(e) => {
                    println!("error: {e:?}");
                    std::process::exit(4);
                }
            }
        }
        _ => println!("usage: status | prompt | type [--delay-ms N] [--expect-pid PID] [--enter] TEXT"),
    }
}
