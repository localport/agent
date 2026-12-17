// Package childproc holds the per-platform process steps shared by the session
// helper and the agent child: the path that re-executes the running binary
// (Self), an exit watch that leaves the child unreaped so its pid and group
// stay reserved for signals, and revoking a PTY to end a blocked master Read.
package childproc
