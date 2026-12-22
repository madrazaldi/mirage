mod cli;
mod client;
mod codec;
mod link;
mod mux;
mod path;
mod predict;
mod server;
mod streams;
mod sys;
mod vt;
mod width;

const USAGE: &str = "\
mrg - Mirage, a remote shell that feels local

usage:
  mrg [options] [user@]host [command...]   open a session or run a command
  mrg attach [options] [user@]host [session]   pick up a detached session
  mrg ls [user@]host                       list sessions on a host
  mrg kill [user@]host session             end a session
  mrg cp [scp options] source... target    copy files (scp through mrg)
  mrg sftp [sftp options] [user@]host      browse and copy files
  mrg install [user@]host                  copy mrg to a host over ssh
  mrg version

All of ssh's options work and mean the same, such as -p -i -l -J -o -F -t -T -n -N -f -s
-L -R -D -W -A -X -Y -g -v -q, and so do ssh's configuration files, keys and known hosts.
On a host without mrg, plain ssh takes over.

options of its own:
  --predict WHEN         local echo: adaptive (default), always, never
  --hide-typing          send keys on a steady clock so that their timing gives nothing away
  --via PATH             auto (default), udp, or ssh for networks without UDP
  --ports LOW:HIGH       UDP ports the server may use (default 60001:60999)
  --remote COMMAND       mrg command on the host (default: mrg)
  --ssh COMMAND          ssh command to use (default: ssh)
  --stats FILE           write statistics about a terminal session on exit

inside a session, after Enter: ~. disconnects (work still running on the host is kept),
~^Z suspends, ~# counts forwarded connections, ~~ types a ~, ~? lists these.
";

pub fn die(m: &str) -> ! {
    eprintln!("mrg: {m}");
    std::process::exit(255)
}

fn finish(r: Result<i32, String>) -> ! {
    match r {
        Ok(c) => std::process::exit(c),
        Err(e) => die(&e),
    }
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).filter_map(|k| u8::from_str_radix(s.get(2 * k..2 * k + 2)?, 16).ok()).collect()
}

fn server_main(v: &[String]) -> ! {
    let mut a = server::Args { size: (80, 24), ports: (60001, 60999), ..Default::default() };
    let mut names = vec![];
    let mut i = 0;
    while i < v.len() {
        i += 1;
        match v[i - 1].as_str() {
            "--terminal" => a.terminal = true,
            "--streams" => a.mux = true,
            "--agent" => a.agent = true,
            "--hold" => a.hold = true,
            "--aes" => a.aes = true,
            s if !s.starts_with("--") => names.push(s.to_string()),
            s => {
                let val = v.get(i).cloned().unwrap_or_default();
                i += 1;
                match s {
                    "--size" => {
                        let (c, r) = val.split_once('x').unwrap_or(("80", "24"));
                        a.size = (c.parse().unwrap_or(80).clamp(2, 2000), r.parse().unwrap_or(24).clamp(2, 1000));
                    }
                    "--ports" => a.ports = cli::ports(&val).unwrap_or_else(|| die("bad port range")),
                    "--term" => a.term = val,
                    "--colorterm" => a.env.push(("COLORTERM".into(), val)),
                    "--term-program" => a.env.push(("TERM_PROGRAM".into(), val)),
                    "--term-version" => a.env.push(("TERM_PROGRAM_VERSION".into(), val)),
                    "--lang" => {
                        if std::env::var("LANG").map_or(true, |l| l.is_empty() || l == "C") {
                            a.env.push(("LANG".into(), val))
                        }
                    }
                    "--x11" => a.x11 = Some(val),
                    "--subsystem" => a.subsystem = Some(val),
                    "--open" => a.open = unhex(&val),
                    "--" => {
                        a.command = Some(String::from_utf8_lossy(&unhex(&val)).into_owned());
                        break;
                    }
                    _ => die(&format!("this host's mrg does not know {s}; update it with mrg install")),
                }
            }
        }
    }
    let name = names.get(1).map_or("-", |s| s.as_str());
    match names.first().map(|s| s.as_str()) {
        Some("start") => finish(server::start(a, None)),
        Some("attach") if a.terminal => finish(server::start(a, Some(name))),
        Some("ls") => std::process::exit(server::list()),
        Some("kill") => std::process::exit(server::kill_session(name)),
        _ => die("the two hosts have different versions; update the older one with mrg install"),
    }
}

fn main() {
    let mut args = std::env::args();
    let me = args.next().unwrap_or_default();
    let v: Vec<String> = args.collect();
    // Under the name ssh, this behaves like ssh and nothing else.
    if me.rsplit('/').next() == Some("ssh") {
        if v.is_empty() {
            cli::exec(&[cli::real_ssh()]);
        }
        finish(streams::run(cli::parse(&v, "", true), false));
    }
    let first = v.first().map(|s| s.as_str()).unwrap_or("");
    match first {
        "server" => server_main(&v[1..]),
        "relay" => finish(server::relay_to(&v[1..].iter().filter_map(|p| p.parse().ok()).collect::<Vec<_>>())),
        "version" | "--version" => {
            println!("mrg {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        "" | "help" | "--help" | "-h" => {
            print!("{USAGE}");
            return;
        }
        "cp" => cli::with_us("scp", &v[1..]),
        "sftp" => cli::with_us("sftp", &v[1..]),
        "__codec" | "__vt" => return selftest(&v),
        _ => {}
    }
    let verb = if ["attach", "ls", "kill", "install"].contains(&first) { first } else { "" };
    let o = cli::parse(&v[!verb.is_empty() as usize..], verb, false);
    match verb {
        "ls" => std::process::exit(streams::simple(&o, "server ls")),
        "kill" => {
            let s = o.session.clone().unwrap_or_else(|| die("which session?"));
            std::process::exit(streams::simple(&o, &format!("server kill {}", client::safe(&s))))
        }
        "install" => finish(streams::install(&o)),
        "attach" => {
            if o.kind != cli::Kind::Terminal {
                die("attaching needs a terminal");
            }
            finish(streams::run(o, true))
        }
        _ => finish(streams::run(o, false)),
    }
}

/// Deterministic checks of the codec and the terminal model.
fn selftest(v: &[String]) {
    use std::io::Write;
    let data = std::fs::read(&v[1]).unwrap_or_else(|e| die(&e.to_string()));
    if v[0] == "__codec" {
        let step: usize = v.get(2).and_then(|x| x.parse().ok()).unwrap_or(1 << 20);
        let fast = v.get(3).is_some();
        let (mut e, mut d) = (codec::Encoder::new(), codec::Decoder::new());
        let (mut out, mut back, mut t) = (vec![], vec![], [0u64; 2]);
        for c in data.chunks(step) {
            let mut c = c;
            while !c.is_empty() {
                let a = sys::now();
                let (n, b) = e.encode(c, link::MAX_BODY, fast);
                let m = sys::now();
                d.decode(&b, &mut back).unwrap_or_else(|| die("decode failed"));
                t[0] += m - a;
                t[1] += sys::now() - m;
                sys::put_varint(&mut out, b.len() as u64);
                out.extend_from_slice(&b);
                c = &c[n..];
            }
        }
        if back != data {
            die("round trip mismatch");
        }
        eprintln!("{} -> {} bytes, encode {:.1} MB/s, decode {:.1} MB/s", data.len(), out.len(), data.len() as f64 / t[0].max(1) as f64, data.len() as f64 / t[1].max(1) as f64);
        let _ = std::io::stdout().write_all(&out);
    } else {
        let n = |i: usize| v[i].parse().unwrap_or(80);
        let mut t = vt::Vt::new(n(2), n(3), 100);
        let a = sys::now();
        t.feed(&data);
        eprintln!("{:.1} MB/s", data.len() as f64 / (sys::now() - a).max(1) as f64);
        print!("{}", t.dump());
        // A repaint must reproduce the screen exactly.
        let mut u = vt::Vt::new(n(2), n(3), 100);
        u.feed(&t.repaint());
        println!("repaint {}", if u.dump() == t.dump() { "identical" } else { "DIFFERS" });
        print!("{}", if u.dump() == t.dump() { String::new() } else { u.dump() });
    }
}
