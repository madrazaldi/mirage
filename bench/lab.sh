#!/bin/bash
# Runs a command on the "client" side of an emulated network with a real sshd on the other side.
# No root needed: everything lives in user and network namespaces.
# usage: lab.sh RTT_MS LOSS_PCT RATE CMD...     (RATE like 20mbit, or 0 for unlimited)
if [ -z "$LAB_IN" ]; then
  T=$(mktemp -d /tmp/mirage-lab.XXXXXX); export LAB=$T LAB_IN=1 LAB_UID=$(id -u) LAB_GID=$(id -g)
  unshare -Urnm --kill-child --pid --fork --mount-proc "$0" "$@"; rc=$?; rm -rf "$T"; exit $rc
fi
if [ "$LAB_IN" = 1 ]; then
  export LAB_IN=2
  mount -t tmpfs t /run; mkdir -p /run/netns /run/lab; chmod 777 /run/lab
  # sshd chowns terminals to group tty, which has no id in this namespace; hide it.
  grep -v '^tty:' /etc/group > $LAB/group; mount --bind $LAB/group /etc/group
  RTT=$1 LOSS=$2 RATE=$3; shift 3
  ip netns add c; ip netns add s
  ip link add vc netns c type veth peer name vs netns s
  half=$(awk "BEGIN{print $RTT/2}"); r=""; [ "$RATE" != 0 ] && r="rate $RATE"
  for x in "c vc 1" "s vs 2"; do set -- $x "$@"; n=$1 d=$2 a=$3; shift 3
    N="nsenter --net=/run/netns/$n"
    $N ip link set lo up; $N ip addr add 10.9.0.$a/24 dev $d; $N ip link set $d mtu 1280 up
    $N ethtool -K $d tso off gso off gro off 2>/dev/null
    $N tc qdisc add dev $d root netem limit 2000 delay ${half}ms loss ${LOSS}% $r
  done
  ssh-keygen -q -t ed25519 -N '' -f $LAB/host; ssh-keygen -q -t ed25519 -N '' -f $LAB/id
  cp $LAB/id.pub $LAB/auth
  cat > $LAB/sshd <<J
Port 2222
HostKey $LAB/host
AuthorizedKeysFile $LAB/auth
StrictModes no
UsePAM no
PidFile none
MaxStartups 100
SetEnv XDG_RUNTIME_DIR=/run/lab
X11Forwarding yes
Subsystem sftp $(ls /usr/lib/ssh/sftp-server /usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server 2>/dev/null | head -1)
J
  cat > $LAB/ssh <<J
Host lab
  HostName 10.9.0.2
  Port 2222
  User $(getent passwd $LAB_UID | cut -d: -f1)
  IdentityFile $LAB/id
  IdentitiesOnly yes
  UserKnownHostsFile $LAB/kh
  StrictHostKeyChecking no
  LogLevel ERROR
J
  U="unshare -U --map-user=$LAB_UID --map-group=$LAB_GID"
  export XDG_RUNTIME_DIR=/run/lab
  for v in $(env | grep -oE '^(CLAUDE[A-Z_]*|ANTHROPIC[A-Z_]*|T3[A-Z_]*|REX_[A-Z_]*|CODEX_[A-Z_]*|SSH_[A-Z_]*)'); do unset $v; done
  nsenter --net=/run/netns/s $U /usr/bin/sshd -D -f $LAB/sshd -E $LAB/sshd.log &
  sleep 0.4
  # LAB_HOOK runs as root of the namespaces, with $C and $S prefixes to enter either side.
  [ -n "$LAB_HOOK" ] && C='nsenter --net=/run/netns/c' S='nsenter --net=/run/netns/s' HALF=$half bash -c "$LAB_HOOK" &
  nsenter --net=/run/netns/c $U "$@"; rc=$?
  [ $rc != 0 ] && [ -n "$LAB_DEBUG" ] && tail -5 $LAB/sshd.log
  exit $rc
fi
