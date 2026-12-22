mod client;
mod codec;
mod link;
mod predict;
mod server;
mod sys;
mod vt;
mod width;

const USAGE: &str = "\
mirage - a remote shell that feels local

usage:
  mirage [options] [user@]host [-- command...]   open a session
  mirage attach [user@]host [session]            pick up a detached session
  mirage ls [user@]host                          list sessions on a host
  mirage kill [user@]host session                end a session
  mirage install [user@]host                     copy mirage to a host over ssh
  mirage version

options:
  -p PORT                ssh port
  -i FILE                ssh identity file
  --ssh COMMAND          ssh command to use (default: ssh)
  --predict WHEN         local echo: adaptive (default), always, never
  --via PATH             auto (default), udp, or ssh for networks without UDP
  --ports LOW:HIGH       UDP ports the server may use (default 60001:60999)
  --remote COMMAND       mirage command on the host (default: mirage)
  --stats FILE           write connection statistics on exit

inside a session: Enter ~ . disconnects. Work still running on the host is kept.
";

fn die(m: &str) -> ! {
    eprintln!("mirage: {m}");
    std::process::exit(255)
}

fn ports(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once(':').unwrap_or((s, s));
    let (a, b) = (a.parse().ok()?, b.parse().ok()?);
    (a > 0 && a <= b).then_some((a, b))
}

fn finish(r: Result<i32, String>) -> ! {
    match r {
        Ok(c) => std::process::exit(c),
        Err(e) => die(&e),
    }
}

fn server_main(v: &[String]) -> ! {
    let mut a = server::Args { size: (80, 24), ports: (60001, 60999), ..Default::default() };
    let mut names = vec![];
    let mut i = 0;
    while i < v.len() {
        let val = || v.get(i + 1).cloned().unwrap_or_default();
        match v[i].as_str() {
            "--size" => {
                let x = val();
                let (c, r) = x.split_once('x').unwrap_or(("80", "24"));
                a.size = (c.parse().unwrap_or(80).clamp(2, 2000), r.parse().unwrap_or(24).clamp(2, 1000));
            }
            "--ports" => a.ports = ports(&val()).unwrap_or_else(|| die("bad port range")),
            "--term" => a.term = val(),
            "--colorterm" => a.env.push(("COLORTERM".into(), val())),
            "--term-program" => a.env.push(("TERM_PROGRAM".into(), val())),
            "--term-version" => a.env.push(("TERM_PROGRAM_VERSION".into(), val())),
            "--lang" => {
                if std::env::var("LANG").map_or(true, |l| l.is_empty() || l == "C") {
                    a.env.push(("LANG".into(), val()))
                }
            }
            "--" => {
                let h = v.get(i + 1).map_or("", |s| s.as_str());
                let b: Vec<u8> = (0..h.len() / 2).filter_map(|k| u8::from_str_radix(h.get(2 * k..2 * k + 2)?, 16).ok()).collect();
                a.command = Some(String::from_utf8_lossy(&b).into_owned());
                break;
            }
            _ => {
                names.push(v[i].clone());
                i += 1;
                continue;
            }
        }
        i += 2;
    }
    let name = names.get(1).map_or("-", |s| s.as_str());
    match names.first().map(|s| s.as_str()) {
        Some("new") => finish(server::new(a)),
        Some("attach") => finish(server::attach(name, &a)),
        Some("ls") => std::process::exit(server::list()),
        Some("kill") => std::process::exit(server::kill_session(name)),
        _ => die("unknown server command"),
    }
}

fn main() {
    let v: Vec<String> = std::env::args().skip(1).collect();
    let first = v.first().map(|s| s.as_str()).unwrap_or("");
    match first {
        "server" => server_main(&v[1..]),
        "relay" => finish(server::relay(v.get(1).and_then(|p| p.parse().ok()).unwrap_or_else(|| die("bad port")))),
        "version" | "--version" | "-V" => {
            println!("mirage {} (rust)", env!("CARGO_PKG_VERSION"));
            return;
        }
        "" | "help" | "--help" | "-h" => {
            print!("{USAGE}");
            return;
        }
        "__codec" | "__vt" => return selftest(&v),
        _ => {}
    }
    let mut o = client::Opts { ssh: vec!["ssh".into()], host: String::new(), command: vec![], ports: "60001:60999".into(), predict: predict::Mode::Adaptive, via: "auto".into(), remote: "mirage".into(), attach: None, stats: None };
    let mut extra = vec![];
    let verb = if ["attach", "ls", "kill", "install"].contains(&first) { first } else { "" };
    let mut names = vec![];
    let mut i = !verb.is_empty() as usize;
    while i < v.len() {
        let val = || v.get(i + 1).cloned().unwrap_or_else(|| die(&format!("{} needs a value", v[i])));
        match v[i].as_str() {
            "-p" | "-i" => extra.extend([v[i].clone(), val()]),
            "--ssh" => o.ssh = val().split_whitespace().map(String::from).collect(),
            "--predict" => {
                o.predict = match val().as_str() {
                    "adaptive" => predict::Mode::Adaptive,
                    "always" => predict::Mode::Always,
                    "never" => predict::Mode::Never,
                    _ => die("--predict takes adaptive, always or never"),
                }
            }
            "--via" => {
                o.via = val();
                if !["auto", "udp", "ssh"].contains(&o.via.as_str()) {
                    die("--via takes auto, udp or ssh")
                }
            }
            "--ports" => {
                o.ports = val();
                ports(&o.ports).unwrap_or_else(|| die("bad port range"));
            }
            "--remote" => o.remote = val(),
            "--stats" => o.stats = Some(val()),
            "--" => {
                o.command = v[i + 1..].to_vec();
                break;
            }
            s if s.starts_with('-') => die(&format!("unknown option {s}")),
            s => {
                names.push(s.to_string());
                i += 1;
                if names.len() == 1 && verb.is_empty() && i < v.len() && !v[i].starts_with('-') {
                    // `mirage host command` works like ssh.
                    o.command = v[i..].to_vec();
                    break;
                }
                continue;
            }
        }
        i += 2;
    }
    if o.ssh.is_empty() {
        die("--ssh is empty");
    }
    o.ssh.extend(extra);
    o.host = names.first().cloned().unwrap_or_else(|| die("no host given"));
    let session = names.get(1).cloned();
    match verb {
        "ls" => std::process::exit(client::simple(&o, "server ls")),
        "kill" => std::process::exit(client::simple(&o, &format!("server kill {}", client::safe(&session.unwrap_or_else(|| die("which session?")))))),
        "install" => finish(client::install(&o)),
        "attach" => o.attach = Some(session.unwrap_or_default()),
        _ => {}
    }
    finish(client::run(&o))
}

/// Deterministic checks of the codec and the terminal model.
fn selftest(v: &[String]) {
    use std::io::Write;
    let data = std::fs::read(&v[1]).unwrap_or_else(|e| die(&e.to_string()));
    if v[0] == "__codec" {
        let step: usize = v.get(2).and_then(|x| x.parse().ok()).unwrap_or(1 << 20);
        let (mut e, mut d) = (codec::Encoder::new(), codec::Decoder::new());
        let (mut out, mut back, mut t) = (vec![], vec![], [0u64; 2]);
        for c in data.chunks(step) {
            let mut c = c;
            while !c.is_empty() {
                let a = sys::now();
                let (n, b) = e.encode(c, link::MAX_BODY);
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
