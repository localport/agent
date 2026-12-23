#!/bin/sh
# The guest half of scripts/test-elevate.sh. Runs as root and starts each command
# as the user lpuser in a terminal, through script(1) or expect(1).
#
# LP             the localport binary
# TOKEN          a join token; it is never spent and never in an argument
# TOOL           sudo or doas without a password, or su
# ROOT_PASSWORD  what su asks for
set -u

fail() {
	echo "FAIL: $*"
	exit 1
}

# as_user runs $1 as lpuser in a terminal and prints its output.
as_user() {
	su lpuser -c "script -qec '$1' /dev/null" 2>&1
}

token_file=/home/lpuser/token
printf '%s\n' "$TOKEN" >"$token_file"
chown lpuser "$token_file"
chmod 0600 "$token_file"
up="LOCALPORT_JOIN_TOKEN_FILE=$token_file $LP up --api https://127.0.0.1:1 --wait 0"

# check_up fails unless output $1 shows an up that elevated and stopped at
# its service check, before it asked for the token.
check_up() {
	case $1 in
	*AG199* | *AG200*) fail "up: $1" ;;
	*"asking for it"*) ;;
	*) fail "up did not elevate: $1" ;;
	esac
}

if [ "$TOOL" = su ]; then
	# su asks for root's password on the terminal. While it waits, no process
	# may show the token in its arguments.
	# The script reads the command, token and password from its environment,
	# so none of them is in expect's own arguments.
	# shellcheck disable=SC2016 # Tcl, not shell, expands these
	out=$(UP="$up" expect -c '
		set timeout 30
		spawn su lpuser -c $env(UP)
		expect {
			-re {Password: ?$} {}
			timeout { puts "FAIL: no password prompt"; exit 2 }
			eof { puts "FAIL: up ended before su asked for the password"; exit 2 }
		}
		foreach line [split [exec ps -eo pid=,args=] "\n"] {
			if {[string first $env(TOKEN) $line] >= 0} { puts "FAIL: a process shows the token: $line"; exit 3 }
		}
		puts "ok: no process shows the token while su waits"
		send "$env(ROOT_PASSWORD)\r"
		expect eof
		lassign [wait] pid spawnid os_error status
		exit $status
	' 2>&1) && fail "up exited 0: $out"
	case $out in *"FAIL:"*) fail "$out" ;; esac
	case $out in *"ok: no process shows the token"*) echo "ok: no process shows the token while su waits" ;; *) fail "the process scan did not run: $out" ;; esac
	check_up "$out"
	echo "ok: up elevated through su and stopped before it asked for the token"
	exit 0
fi

out=$(as_user "$LP service install") && fail "service install exited 0: $out"
case $out in *"lists no device"*) ;; *) fail "service install did not reach the root child: $out" ;; esac
echo "ok: service install elevated"

out=$(as_user "$up") && fail "up exited 0: $out"
check_up "$out"
if [ -f /var/log/sudo.log ]; then
	grep -q __elevated /var/log/sudo.log || fail "the sudo log lacks the elevated command"
	if grep -q "$TOKEN" /var/log/sudo.log; then fail "the token is in the sudo log"; fi
	echo "ok: the sudo log holds the elevated command and no token"
fi
echo "ok: up elevated and stopped before it asked for the token"

status=0
su lpuser -c "$LP down </dev/null" >/tmp/down.out 2>&1 || status=$?
[ "$status" = 77 ] || fail "down without a terminal exited $status: $(cat /tmp/down.out)"
grep -q AG198 /tmp/down.out || fail "down without a terminal: $(cat /tmp/down.out)"
echo "ok: no terminal is AG198, exit status 77"
