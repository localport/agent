// Package childproc holds the per-platform process steps shared by the session
// helper and the agent child: the path to re-execute the running binary (Self),
// an exit watch that does not reap the child, so its pid and group stay
// reserved for signals, and a PTY whose Close ends the session.
package childproc
