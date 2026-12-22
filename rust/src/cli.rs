//! The command line: everything ssh accepts, plus a few options and commands of our own.
//! ssh itself works out what the options and its configuration files amount to (`ssh -G`).
use crate::path::quote;
use crate::die;
use crate::predict::Mode;
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// Options of ssh that take a value.
const VALUED: &str = "BbcDEeFIiJLlmOopPQRSWw";
/// Options about this session, which the connection that logs us in must not act on.
const SESSION: &str = "NfnstTWAaXxYLRDg";

/// Where a forwarded connection starts or ends.
#[derive(Clone, Debug, PartialEq)]
pub enum End {
    /// No host means "the usual interface" for a listener.
    Tcp(Option<String>, u16),
    Unix(String),
    /// Whatever the connecting program asks for.
    Socks,
}
impl End {
    /// Reads the forms `ssh -G` prints: `8080`, `[host]:80`, `/a/socket`, `[socks]:0`.
    fn parse(s: &str) -> Option<End> {
        if s == "[socks]:0" {
            return Some(End::Socks);
        }
        if let Some((h, p)) = s.strip_prefix('[').and_then(|r| r.rsplit_once("]:")) {
            return Some(End::Tcp(Some(h.into()), p.parse().ok()?));
        }
        if s.contains('/') {
            return Some(End::Unix(s.into()));
        }
        Some(End::Tcp(None, s.parse().ok()?))
    }
}
impl std::fmt::Display for End {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            End::Tcp(Some(h), p) if h.contains(':') => write!(f, "[{h}]:{p}"),
            End::Tcp(Some(h), p) => write!(f, "{h}:{p}"),
            End::Tcp(None, p) => write!(f, "{p}"),
            End::Unix(p) => write!(f, "{p}"),
            End::Socks => write!(f, "SOCKS"),
        }
    }
}

/// ssh's settings for the host.
#[derive(Default)]
pub struct Conf(HashMap<String, Vec<String>>);
impl Conf {
    fn parse(text: &str) -> Conf {
        let mut m: HashMap<String, Vec<String>> = HashMap::new();
        for l in text.lines() {
            let (k, v) = l.split_once(' ').unwrap_or((l, ""));
            m.entry(k.to_lowercase()).or_default().push(v.trim().into());
        }
        Conf(m)
    }
    pub fn get(&self, k: &str) -> &str {
        self.0.get(k).map_or("", |v| v[0].as_str())
    }
    pub fn on(&self, k: &str) -> bool {
        matches!(self.get(k), "yes" | "true" | "force")
    }
    pub fn number(&self, k: &str) -> u64 {
        self.get(k).parse().unwrap_or(0)
    }
    /// The forwardings of one kind, as (listen here, connect there).
    pub fn forwards(&self, k: &str) -> Vec<(End, End)> {
        let v = self.0.get(k).map_or(&[][..], |v| v);
        v.iter()
            .filter_map(|l| match l.split_once(' ') {
                Some((a, b)) => Some((End::parse(a)?, End::parse(b)?)),
                // `ssh -G` also lists local sockets here; those are not for SOCKS.
                None if !l.starts_with('/') => Some((End::parse(l)?, End::Socks)),
                None => None,
            })
            .collect()
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum Kind {
    /// An interactive terminal with instant echo.
    Terminal,
    /// A command with separate input, output and error streams.
    Pipes,
    /// A remote terminal although ours is redirected (`-tt`, or `-t` with output to a pipe).
    PipedTerminal,
    Subsystem,
    /// Only forwardings (`-N`).
    Nothing,
    /// Input and output go to one address (`-W`).
    Connect(End),
}

pub struct Opts {
    /// The real ssh.
    pub ssh: Vec<String>,
    /// Options for the connections we make with it.
    pub login: Vec<String>,
    /// What to pass to it to do all of this without us.
    pub plain: Vec<String>,
    pub host: String,
    pub session: Option<String>,
    pub command: Option<String>,
    pub kind: Kind,
    pub conf: Conf,
    pub background: bool,
    pub no_input: bool,
    pub quiet: bool,
    pub verbose: bool,
    pub escape: Option<u8>,
    pub ports: String,
    pub predict: Mode,
    pub via: String,
    pub remote: String,
    pub stats: Option<String>,
    pub hide_typing: bool,
}

/// The first ssh on the PATH that is not this program under another name.
pub fn real_ssh() -> String {
    let me = std::env::current_exe().and_then(|p| p.canonicalize()).ok();
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|d| d.join("ssh"))
        .chain([PathBuf::from("/usr/bin/ssh")])
        .find(|p| p.is_file() && p.canonicalize().ok() != me)
        .map_or("ssh".into(), |p| p.to_string_lossy().into_owned())
}

/// Replaces this process.
pub fn exec(argv: &[String]) -> ! {
    use std::os::unix::process::CommandExt;
    let e = Command::new(&argv[0]).args(&argv[1..]).exec();
    die(&format!("cannot run {}: {e}", argv[0]))
}

pub fn ports(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once(':').unwrap_or((s, s));
    let (a, b) = (a.parse().ok()?, b.parse().ok()?);
    (a > 0 && a <= b).then_some((a, b))
}

/// Reads the arguments after the verb, if there is one. `strict` leaves out what ssh does not have.
pub fn parse(v: &[String], verb: &str, strict: bool) -> Opts {
    let mut flags: Vec<(char, Option<String>)> = vec![];
    let (mut ssh, mut custom) = (vec![], false);
    let (mut range, mut via, mut remote, mut stats) = ("60001:60999".to_string(), "auto".to_string(), "mrg".to_string(), None);
    let (mut predict, mut hide_typing) = (Mode::Adaptive, false);
    let mut names: Vec<String> = vec![];
    let wanted = if verb.is_empty() { 1 } else { 2 };
    let mut i = 0;
    while i < v.len() {
        let a = &v[i];
        i += 1;
        if a == "--" {
            if names.is_empty() && i < v.len() {
                names.push(v[i].clone());
                i += 1;
                if wanted == 2 && i < v.len() {
                    names.push(v[i].clone());
                    i += 1;
                }
            }
            break;
        }
        if a.starts_with("--") && !strict {
            let mut val = || {
                i += 1;
                v.get(i - 1).cloned().unwrap_or_else(|| die(&format!("{a} needs a value")))
            };
            match a.as_str() {
                "--ssh" => {
                    ssh = val().split_whitespace().map(String::from).collect();
                    custom = true;
                }
                "--predict" => {
                    predict = match val().as_str() {
                        "adaptive" => Mode::Adaptive,
                        "always" => Mode::Always,
                        "never" => Mode::Never,
                        _ => die("--predict takes adaptive, always or never"),
                    }
                }
                "--via" => {
                    via = val();
                    if !["auto", "udp", "ssh"].contains(&via.as_str()) {
                        die("--via takes auto, udp or ssh")
                    }
                }
                "--ports" => {
                    range = val();
                    ports(&range).unwrap_or_else(|| die("bad port range"));
                }
                "--remote" => remote = val(),
                "--stats" => stats = Some(val()),
                "--hide-typing" => hide_typing = true,
                _ => die(&format!("unknown option {a}")),
            }
            continue;
        }
        if a.len() > 1 && a.starts_with('-') {
            let mut rest = a[1..].chars();
            while let Some(c) = rest.next() {
                if VALUED.contains(c) {
                    let mut x: String = rest.collect();
                    if x.is_empty() {
                        x = v.get(i).cloned().unwrap_or_else(|| die(&format!("option requires an argument -- {c}")));
                        i += 1;
                    }
                    flags.push((c, Some(x)));
                    break;
                }
                if !c.is_ascii_alphanumeric() {
                    die(&format!("unknown option {a}"));
                }
                flags.push((c, None));
            }
            continue;
        }
        if names.len() == wanted {
            i -= 1;
            break;
        }
        names.push(a.clone());
        if names.len() == 1 && verb.is_empty() && i < v.len() && !v[i].starts_with('-') {
            break;
        }
    }
    let command = if i < v.len() { Some(v[i..].join(" ")) } else { None };
    if ssh.is_empty() {
        if custom {
            die("--ssh is empty");
        }
        ssh = vec![real_ssh()];
    }
    let has = |c: char| flags.iter().any(|f| f.0 == c);
    let words = |keep: &dyn Fn(char) -> bool| -> Vec<String> {
        let mut o = vec![];
        for (c, x) in flags.iter().filter(|f| keep(f.0)) {
            o.push(format!("-{c}"));
            o.extend(x.clone());
        }
        o
    };
    let mut plain = words(&|_| true);
    if "OQVGwM".chars().any(|c| has(c)) {
        // Queries, tunnel devices and connection sharing are ssh's own business.
        let end = if names.is_empty() { vec![] } else { vec!["--".to_string()] };
        exec(&[ssh, plain, end, names, command.into_iter().collect()].concat());
    }
    let Some(host) = names.first().cloned() else { die("no host given") };

    let out = Command::new(&ssh[0]).args(&ssh[1..]).args(words(&|c| !"fs".contains(c))).args(["-G", "--", &host]).stdin(Stdio::null()).output();
    let conf = match out {
        Ok(o) if o.status.success() => Conf::parse(&String::from_utf8_lossy(&o.stdout)),
        Ok(o) if !custom => {
            eprint!("{}", String::from_utf8_lossy(&o.stderr));
            std::process::exit(255)
        }
        Err(e) if !custom => die(&format!("cannot run {}: {e}", ssh[0])),
        _ => Conf::default(),
    };
    let command = command.or(Some(conf.get("remotecommand").to_string()).filter(|c| !c.is_empty() && c != "none"));

    let tty = |fd: i32| unsafe { libc::isatty(fd) == 1 };
    let force = conf.get("requesttty") == "force";
    let want = match conf.get("requesttty") {
        "force" | "true" | "yes" => true,
        "false" | "no" => false,
        _ => command.is_none() || (!strict && tty(1) && tty(2)),
    };
    let background = has('f') || conf.on("forkafterauthentication");
    let no_input = has('n') || background || conf.on("stdinnull");
    let kind = if let Some((_, Some(w))) = flags.iter().find(|f| f.0 == 'W') {
        let (h, p) = w.rsplit_once(':').unwrap_or_else(|| die(&format!("Bad stdio forwarding specification '{w}'")));
        Kind::Connect(End::Tcp(Some(h.trim_matches(|c| c == '[' || c == ']').into()), p.parse().unwrap_or_else(|_| die(&format!("Bad stdio forwarding specification '{w}'")))))
    } else if conf.get("sessiontype") == "none" || has('N') {
        Kind::Nothing
    } else if has('s') || conf.get("sessiontype") == "subsystem" {
        Kind::Subsystem
    } else if !want || (!tty(0) && !force) {
        if want && command.is_none() && !has('T') && !has('q') && conf.on("requesttty") {
            eprintln!("Pseudo-terminal will not be allocated because stdin is not a terminal.");
        }
        Kind::Pipes
    } else if tty(0) && tty(1) && !no_input {
        Kind::Terminal
    } else {
        Kind::PipedTerminal
    };
    if background && command.is_none() && kind != Kind::Nothing {
        die("Cannot fork into background without a command to execute.");
    }
    if kind == Kind::Terminal && command.is_some() && !has('t') {
        plain.push("-t".into());
    }
    plain.extend(["--".into(), host.clone()]);
    plain.extend(command.clone().filter(|_| conf.get("remotecommand").is_empty() || conf.get("remotecommand") == "none"));

    // ssh uses the first value it sees for each setting.
    let mut login: Vec<String> = vec![];
    if !conf.0.is_empty() {
        for (k, x) in [("ClearAllForwardings", "yes"), ("RemoteCommand", "none"), ("RequestTTY", "no"), ("ForkAfterAuthentication", "no"), ("StdinNull", "no"), ("SessionType", "default"), ("ForwardAgent", "no"), ("ForwardX11", "no"), ("Tunnel", "no")] {
            // Older versions refuse settings they do not know.
            if k == "RemoteCommand" || !conf.get(&k.to_lowercase()).is_empty() {
                login.extend(["-o".into(), format!("{k}={x}")]);
            }
        }
    }
    login.push("-T".into());
    login.extend(words(&|c| !SESSION.contains(c)));

    Opts {
        ssh,
        login,
        plain,
        host,
        session: names.get(1).cloned(),
        command,
        kind,
        background,
        no_input,
        quiet: has('q') || matches!(conf.get("loglevel"), "QUIET" | "FATAL"),
        verbose: has('v'),
        escape: match conf.get("escapechar") {
            "none" => None,
            e if e.len() == 2 && e.starts_with('^') => Some(e.as_bytes()[1] & 31),
            e => Some(e.bytes().next().unwrap_or(b'~')),
        },
        conf,
        ports: range,
        predict,
        via,
        remote,
        stats,
        hide_typing,
    }
}

// ---- hosts without mrg ---------------------------------------------------------------------

/// Remembers for a day that a host does not have mrg, so that ssh is used for it right away.
fn note(o: &Opts) -> Option<PathBuf> {
    let base = std::env::var("XDG_CACHE_HOME").ok().filter(|s| !s.is_empty()).unwrap_or(format!("{}/.cache", std::env::var("HOME").ok()?));
    let who = [o.conf.get("user"), o.conf.get("hostname"), o.conf.get("port")].join(",");
    Some(PathBuf::from(base).join("mirage/plain").join(who.replace(['/', '\0'], "_")))
}
pub fn known_plain(o: &Opts) -> bool {
    let age = note(o).and_then(|p| p.metadata().ok()?.modified().ok()?.elapsed().ok());
    age.map_or(false, |a| a.as_secs() < 86400)
}
pub fn set_plain(o: &Opts, plain: bool) {
    let Some(p) = note(o) else { return };
    if plain {
        let _ = std::fs::create_dir_all(p.parent().unwrap());
        let _ = std::fs::write(p, "");
    } else {
        let _ = std::fs::remove_file(p);
    }
}

/// Lets ssh do the whole job.
pub fn use_plain(o: &Opts) -> ! {
    if o.kind == Kind::Terminal && !o.quiet {
        eprintln!("mrg: {} does not have mrg, so this is plain ssh. To add it: mrg install {}", o.host, quote_word(&o.host));
    }
    only_ssh(o)
}
/// The same without a word, for what only ssh can do.
pub fn only_ssh(o: &Opts) -> ! {
    exec(&[o.ssh.clone(), o.plain.clone()].concat())
}
fn quote_word(s: &str) -> String {
    if s.chars().all(|c| c.is_ascii_alphanumeric() || "@._-:/".contains(c)) { s.into() } else { quote(s) }
}

/// `mrg cp` and `mrg sftp`: the usual programs, connecting through us.
pub fn with_us(program: &str, args: &[String]) -> ! {
    let me = std::env::current_exe().map_or("mrg".into(), |p| p.to_string_lossy().into_owned());
    exec(&[vec![program.into(), "-S".into(), me], args.to_vec()].concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_what_ssh_prints() {
        let c = Conf::parse("localforward 8080 [localhost]:80\nlocalforward /a.sock /b.sock\nlocalforward [*]:81 [::1]:82\ndynamicforward /a.sock\ndynamicforward 1080\nremoteforward 1090 [socks]:0\nescapechar ~\n");
        let t = |h: &str, p| End::Tcp(Some(h.into()), p);
        assert_eq!(c.forwards("localforward"), [(End::Tcp(None, 8080), t("localhost", 80)), (End::Unix("/a.sock".into()), End::Unix("/b.sock".into())), (t("*", 81), t("::1", 82))]);
        assert_eq!(c.forwards("dynamicforward"), [(End::Tcp(None, 1080), End::Socks)]);
        assert_eq!(c.forwards("remoteforward"), [(End::Tcp(None, 1090), End::Socks)]);
        assert!(c.forwards("nothing").is_empty());
    }
}
