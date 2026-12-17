package ui

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/localport/agent/internal/security"
	"github.com/localport/agent/internal/tunnel"
)

// regionNames maps region slugs to display names; unknown slugs render as
// the uppercased slug.
var regionNames = map[string]string{
	"eu": "EU",
	"us": "US",
	"ap": "Asia Pacific",
}

func regionName(slug string) string {
	if name, ok := regionNames[strings.ToLower(slug)]; ok {
		return name
	}
	return strings.ToUpper(slug)
}

// snap is an immutable, lock-free view of TUI state used while rendering.
// Built once per frame under TUI.mu, then handed to buildFrame.
type snap struct {
	cols, rows int
	title      string
	statusText string // top-right capsule #1, e.g. "Connected" / "Connecting…"
	uptimeText string // top-right capsule #2, e.g. "1m12s"
	errCode    string // bottom-right capsule, opaque edge error code e.g. "AT001"
	edge       string
	tunnels    []tState
	conns      map[string][]tunnel.ActiveConn
	reqs       map[string][]tunnel.RequestInfo
	stats      map[string]tunnel.Stats
	spinner    string
	palette    Palette
}

// buildRightCaps builds the two top-right capsules: one tunnel's state and
// uptime, or for several the connected count and the agent's uptime.
func buildRightCaps(tunnels []tState, agentUptime time.Duration) (status, uptime string) {
	if len(tunnels) == 0 {
		return "starting…", HumanDuration(agentUptime)
	}
	if len(tunnels) == 1 {
		ts := tunnels[0]
		switch {
		case ts.connected && ts.state == tunnel.StateActive:
			return "Connected", HumanDuration(time.Since(ts.connectedAt))
		case ts.state == tunnel.StateConnecting:
			return "Connecting…", HumanDuration(agentUptime)
		case ts.state == tunnel.StateRegistering:
			return "Registering…", HumanDuration(agentUptime)
		case ts.state == tunnel.StateReconnecting:
			return "Reconnecting…", HumanDuration(agentUptime)
		case ts.state == tunnel.StateStopped:
			return "Stopped", HumanDuration(agentUptime)
		case ts.state == tunnel.StateWaiting:
			return "Waiting", HumanDuration(agentUptime)
		}
		return "Idle", HumanDuration(agentUptime)
	}
	connected := 0
	for _, ts := range tunnels {
		if ts.connected && ts.state == tunnel.StateActive {
			connected++
		}
	}
	return fmt.Sprintf("%d/%d connected", connected, len(tunnels)), HumanDuration(agentUptime)
}

// buildFrame returns exactly s.rows formatted lines. Line N renders at row N+1.
//
// Layout:
//
//	row 1            ┌─[ localport ]──────[ Connected ][ 1m12s ]─┐
//	rows 2..H+1      │ <header: per-tunnel status card>          │
//	row H+2          ├─[ live connections ]───────────────[ N ]─┤
//	rows H+3..rows-1 │ <connection rows or centered phrase>       │
//	row rows         └────────────────────────────────────────────┘
func buildFrame(s snap) []string {
	frame := make([]string, s.rows)
	pal := s.palette

	frame[0] = boxTop(s.title, s.statusText, s.uptimeText, s.cols, pal)
	frame[s.rows-1] = boxBottom(s.cols, s.errCode, pal)

	header := renderHeader(s)
	maxHeader := max(s.rows-4, 1)
	if len(header) > maxHeader {
		header = header[:maxHeader]
	}
	for i, line := range header {
		frame[1+i] = boxLine(line, s.cols, pal)
	}

	divLabel, divCount := panelDivider(s)
	divRow := 1 + len(header)
	frame[divRow] = boxDivider(divLabel, divCount, s.cols, pal)

	bodyTop := divRow + 1
	bodyBot := s.rows - 2
	capacity := max(bodyBot-bodyTop+1, 0)

	body := renderConnections(s, capacity)
	for i := range capacity {
		var content string
		if i < len(body) {
			content = body[i]
		}
		frame[bodyTop+i] = boxLine(content, s.cols, pal)
	}
	return frame
}

// renderHeader renders one tunnel's status card or the table of several.
func renderHeader(s snap) []string {
	pal := s.palette
	if len(s.tunnels) == 0 {
		return []string{pal.Muted("waiting for config…")}
	}
	if len(s.tunnels) == 1 {
		return headerSingle(s, s.tunnels[0])
	}
	return headerMulti(s)
}

func headerSingle(s snap, ts tState) []string {
	pal := s.palette

	const labelW = 14
	row := func(label, value string) string {
		return pal.ForegroundDim(padRight(label, labelW)) + pal.Foreground(value)
	}

	lines := make([]string, 0, 12)
	lines = append(lines, "") // top padding inside the box

	if ts.device {
		return append(lines, deviceHeader(s, ts, row, labelW)...)
	}

	tname := ts.tunnelName
	if tname == "" {
		tname = ts.name
	}
	if tname != "" {
		lines = append(lines, row("Name", tname))
	}
	if ts.region != "" {
		name := ts.regionName
		if name == "" {
			name = regionName(ts.region)
		}
		lines = append(lines, row("Region", name))
	}

	urls := ts.urls
	if len(urls) == 0 && ts.url != "" {
		urls = []string{ts.url}
	}
	if len(urls) > 0 {
		first := true
		for _, u := range urls {
			leftCol := pal.ForegroundDim(padRight("", labelW))
			if first {
				leftCol = pal.ForegroundDim(padRight("Forwarding", labelW))
				first = false
			}
			lines = append(lines, leftCol+pal.Primary(u))
		}
	}

	local := buildLocalURL(ts.proto, ts.local)
	localLine := pal.ForegroundDim(padRight("Local", labelW)) + pal.Foreground(local)
	lines = append(lines, localLine)

	st := s.stats[ts.key]
	bandwidth := pal.ForegroundDim("↓ ") + pal.Foreground(HumanBytes(st.BytesIn)) +
		pal.ForegroundDim("   ↑ ") + pal.Foreground(HumanBytes(st.BytesOut))
	lines = append(lines,
		pal.ForegroundDim(padRight("Bandwidth", labelW))+bandwidth,
		row("Connections", strconv.FormatInt(st.ConnectionsServed, 10)),
	)

	if ts.lastErr != "" && ts.state != tunnel.StateActive {
		inner := max(s.cols-4, 20)
		for i, line := range wrapPlain("✕ "+ts.lastErr, inner) {
			if i == 0 {
				lines = append(lines, pal.Destructive(line))
			} else {
				lines = append(lines, pal.DestructiveDim(line))
			}
		}
	}
	lines = append(lines, "") // bottom padding before the divider
	return lines
}

// deviceHeader renders a fleet device's header: its target host and ports.
func deviceHeader(s snap, ts tState, row func(label, value string) string, labelW int) []string {
	pal := s.palette
	lines := make([]string, 0, 10)

	lines = append(lines, row("Device", ts.name))
	if ts.tunnelName != "" {
		lines = append(lines, row("Fleet", ts.tunnelName))
	}
	if ts.region != "" {
		name := ts.regionName
		if name == "" {
			name = regionName(ts.region)
		}
		lines = append(lines, row("Region", name))
	}
	if addr := FirstEndpoint(ts.urls, ts.url, "", 0); addr != "" {
		lines = append(lines,
			pal.ForegroundDim(padRight("Address", labelW))+pal.Primary(addr))
	}
	if ts.local != "" {
		lines = append(lines, row("Serving", ts.local))
	}

	portsLine := pal.ForegroundDim(padRight("Ports", labelW))
	if len(ts.ports) == 0 {
		portsLine += pal.Warning(formatPorts(nil, nil))
	} else {
		portsLine += pal.Foreground(formatPorts(ts.ports, ts.allowed))
	}
	lines = append(lines, portsLine)
	// without --allow-ports only the dashboard list limits this device.
	if ts.allowed == nil {
		lines = append(lines, pal.ForegroundDim(padRight("Limit", labelW))+
			pal.Warning("none: any port the dashboard allows (set --allow-ports)"))
	}

	st := s.stats[ts.key]
	lines = append(lines,
		pal.ForegroundDim(padRight("Bandwidth", labelW))+
			pal.ForegroundDim("\u2193 ")+pal.Foreground(HumanBytes(st.BytesIn))+
			pal.ForegroundDim("   \u2191 ")+pal.Foreground(HumanBytes(st.BytesOut)),
		row("Connections", strconv.FormatInt(st.ConnectionsServed, 10)),
	)

	if ts.lastErr != "" && ts.state != tunnel.StateActive {
		inner := max(s.cols-4, 20)
		for i, line := range wrapPlain("\u2715 "+ts.lastErr, inner) {
			if i == 0 {
				lines = append(lines, pal.Destructive(line))
			} else {
				lines = append(lines, pal.DestructiveDim(line))
			}
		}
	}
	return append(lines, "")
}

// buildLocalURL formats the local address for display.
func buildLocalURL(proto, addr string) string {
	if addr == "" {
		return proto
	}
	switch proto {
	case "http", "https", "tcp", "tls":
		return proto + "://" + addr
	}
	return addr
}

func padRight(s string, w int) string {
	if len(s) >= w {
		return s
	}
	return s + strings.Repeat(" ", w-len(s))
}

func headerMulti(s snap) []string {
	pal := s.palette
	header := pal.ForegroundDim("edge ") + pal.Foreground(s.edge)
	// Header, blank line, column titles, one row per tunnel.
	lines := make([]string, 0, 3+len(s.tunnels))
	lines = append(lines, header, "")

	const stateW = 14
	nameW := 4
	for i := range s.tunnels {
		if n := len(s.tunnels[i].name); n > nameW {
			nameW = n
		}
	}
	nameW++

	urlW := max(s.cols-4-nameW-stateW-4, 12)

	cols := pal.Muted(fmt.Sprintf("%-*s  %-*s  %-*s",
		nameW, "NAME", stateW, "STATE", urlW, "URL/PORT"))
	lines = append(lines, cols)

	for i := range s.tunnels {
		ts := s.tunnels[i]
		pill := statePill(ts, pal)
		urlOrPort := ts.url
		if urlOrPort == "" {
			urlOrPort = protoTarget(&ts)
		}
		row := fmt.Sprintf("%-*s  %s  %s",
			nameW, pal.Foreground(ts.name),
			padVisible(pill, stateW),
			pal.ForegroundMid(truncate(urlOrPort, urlW)),
		)
		lines = append(lines, row)
	}
	return lines
}

// statePill is the colored status chip.
func statePill(ts tState, pal Palette) string {
	if ts.connected && ts.state == tunnel.StateActive {
		return pal.PrimaryBold("● connected")
	}
	switch ts.state {
	case tunnel.StateActive:
		return pal.Primary("● active")
	case tunnel.StateConnecting:
		return pal.Warning("◌ connecting")
	case tunnel.StateRegistering:
		return pal.Warning("◌ registering")
	case tunnel.StateReconnecting:
		return pal.Warning("↻ reconnecting")
	case tunnel.StateStopped:
		return pal.Destructive("✕ stopped")
	case tunnel.StateWaiting:
		return pal.Warning("◷ waiting")
	}
	return pal.Muted("· idle")
}

// waitingText words a wait as `localport status` does for a device.
func waitingText(code string, nextRetry time.Time) string {
	refusal := "refused"
	if code = security.SanitizeDisplay(code); code != "" {
		refusal = "refused with " + code
	}
	retry := ""
	if !nextRetry.IsZero() {
		retry = ", next try " + nextRetry.Local().Format(time.TimeOnly)
	}
	return "waiting: " + refusal + "; it retries on its own" + retry
}

func protoTarget(ts *tState) string {
	if ts.device {
		return formatPorts(ts.ports, ts.allowed)
	}
	switch {
	case ts.port > 0 && ts.subdomain != "":
		return fmt.Sprintf("%s :%d (%s)", ts.proto, ts.port, ts.subdomain)
	case ts.port > 0:
		return fmt.Sprintf("%s :%d", ts.proto, ts.port)
	case ts.subdomain != "":
		return ts.proto + " " + ts.subdomain
	}
	return ts.proto
}

// renderConnections lays out the bottom panel, using at most `capacity` lines.
// An http tunnel shows one row per HTTP request; every other protocol shows one
// row per live connection.
func renderConnections(s snap, capacity int) []string {
	if capacity <= 0 {
		return nil
	}
	pal := s.palette

	if len(s.tunnels) == 1 {
		ts := s.tunnels[0]
		if !ts.connected || ts.state != tunnel.StateActive {
			return centeredPanel(connectingPhrase(ts, s.spinner, pal), capacity, s.cols)
		}
		if bottomCount(ts, s) == 0 {
			return centeredPanel(bottomEmptyMsg(ts, pal), capacity, s.cols)
		}
		return bottomRows(ts, s, capacity, s.cols, pal)
	}

	lines := make([]string, 0, capacity)
	for i, ts := range s.tunnels {
		if i > 0 && len(lines) < capacity {
			lines = append(lines, "")
		}
		if len(lines) >= capacity {
			break
		}
		groupHeader := pal.PrimaryMid("┄ "+ts.name+" ") +
			pal.Muted("· ") + statePill(ts, pal)
		lines = append(lines, groupHeader)
		if len(lines) >= capacity {
			break
		}

		if !ts.connected || ts.state != tunnel.StateActive {
			lines = append(lines, "  "+connectingPhrase(ts, s.spinner, pal))
			continue
		}
		if bottomCount(ts, s) == 0 {
			lines = append(lines, "  "+bottomEmptyMsg(ts, pal))
			continue
		}
		groupsLeft := len(s.tunnels) - i - 1
		reserved := groupsLeft * 2
		groupCap := max(capacity-len(lines)-reserved, 1)
		for _, row := range bottomRows(ts, s, groupCap, s.cols-2, pal) {
			if len(lines) >= capacity {
				break
			}
			lines = append(lines, "  "+row)
		}
	}
	return lines
}

// panelDivider labels the bottom panel as connections for a single device,
// requests for a single http tunnel and live connections otherwise.
func panelDivider(s snap) (label, count string) {
	if len(s.tunnels) == 1 && s.tunnels[0].device {
		return "connections", strconv.FormatInt(s.stats[s.tunnels[0].key].ConnectionsServed, 10)
	}
	if len(s.tunnels) == 1 && httpProto(s.tunnels[0].proto) {
		return "requests", strconv.FormatInt(s.stats[s.tunnels[0].key].RequestsServed, 10)
	}
	total := 0
	for _, list := range s.conns {
		total += len(list)
	}
	return "live connections", strconv.Itoa(total)
}

func httpProto(proto string) bool { return proto == "http" || proto == "https" }

func bottomCount(ts tState, s snap) int {
	if ts.device {
		return len(ts.events)
	}
	if httpProto(ts.proto) {
		return len(s.reqs[ts.key])
	}
	return len(s.conns[ts.key])
}

func bottomEmptyMsg(ts tState, pal Palette) string {
	switch {
	case ts.device && len(ts.ports) == 0:
		return pal.Muted("no ports allowed: edit this device in the dashboard")
	case ts.device:
		return pal.Muted("no connections yet")
	case httpProto(ts.proto):
		return pal.Muted("no requests yet")
	}
	return pal.Muted("no live connections")
}

func bottomRows(ts tState, s snap, capacity, cols int, pal Palette) []string {
	if ts.device {
		return renderDeviceLog(ts, capacity, cols, pal)
	}
	if httpProto(ts.proto) {
		return renderRequestTable(s.reqs[ts.key], capacity, cols, pal)
	}
	return renderConnTable(s.conns[ts.key], capacity, cols, pal)
}

func connectingPhrase(ts tState, spin string, pal Palette) string {
	switch ts.state {
	case tunnel.StateConnecting:
		return pal.Warning(spin) + " " + pal.ForegroundMid("connecting…")
	case tunnel.StateRegistering:
		return pal.Warning(spin) + " " + pal.ForegroundMid("registering…")
	case tunnel.StateReconnecting:
		return pal.Warning(spin) + " " + pal.ForegroundMid("reconnecting…")
	case tunnel.StateStopped:
		return pal.Destructive("✕ stopped")
	case tunnel.StateWaiting:
		return pal.Warning("◷") + " " + pal.ForegroundMid(waitingText(ts.waitCode, ts.nextRetry))
	}
	return pal.Muted("· idle")
}

// renderConnTable formats one row per ActiveConn, newest first. The remote
// address omits the source port.
//
//	IP                           DUR     ↓ IN       ↑ OUT
//	203.0.113.4                 3m12s    1.2 MB    430 KB
func renderConnTable(conns []tunnel.ActiveConn, capacity, cols int, pal Palette) []string {
	if capacity <= 0 || len(conns) == 0 {
		return nil
	}
	sorted := append([]tunnel.ActiveConn(nil), conns...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].StartedAt.After(sorted[j].StartedAt)
	})

	innerW := max(cols-4, 20)
	const durW, byteW, gap = 8, 10, 2
	remoteW := max(innerW-durW-byteW*2-gap*3, 12)
	gapStr := strings.Repeat(" ", gap)

	header := padVisible(pal.Muted("IP"), remoteW) + gapStr +
		padVisible(pal.Muted("DUR"), durW) + gapStr +
		padLeftVisible(pal.Muted("↓ IN"), byteW) + gapStr +
		padLeftVisible(pal.Muted("↑ OUT"), byteW)

	rows := make([]string, 0, capacity)
	rows = append(rows, header)

	now := time.Now()
	for _, c := range sorted {
		if len(rows) >= capacity {
			break
		}
		remote := c.Remote
		if remote == "" {
			remote = "-"
		} else if host, _, err := net.SplitHostPort(remote); err == nil && host != "" {
			remote = host
		}
		row := padVisible(pal.Foreground(truncate(remote, remoteW)), remoteW) + gapStr +
			padVisible(pal.Foreground(HumanDuration(now.Sub(c.StartedAt))), durW) + gapStr +
			padLeftVisible(pal.Primary(HumanBytes(c.BytesIn)), byteW) + gapStr +
			padLeftVisible(pal.Primary(HumanBytes(c.BytesOut)), byteW)
		rows = append(rows, row)
	}
	if extra := len(sorted) - (capacity - 1); extra > 0 {
		rows[capacity-1] = pal.Muted(fmt.Sprintf("…and %d more", extra))
	}
	return rows
}

// renderRequestTable formats one row per HTTP request, newest last. http
// tunnels show it in place of the connection table.
//
//	TIME      METHOD  PATH                    STATUS   DUR
//	15:04:05  POST    /webhook/slack          200      142ms
//	15:04:06  GET     /health                 200        3ms
func renderRequestTable(reqs []tunnel.RequestInfo, capacity, cols int, pal Palette) []string {
	if capacity <= 0 || len(reqs) == 0 {
		return nil
	}

	innerW := max(cols-4, 20)
	const timeW, methodW, statusW, durW, gap = 8, 7, 6, 8, 2
	pathW := max(innerW-timeW-methodW-statusW-durW-gap*4, 10)
	gapStr := strings.Repeat(" ", gap)

	header := padVisible(pal.Muted("TIME"), timeW) + gapStr +
		padVisible(pal.Muted("METHOD"), methodW) + gapStr +
		padVisible(pal.Muted("PATH"), pathW) + gapStr +
		padVisible(pal.Muted("STATUS"), statusW) + gapStr +
		padLeftVisible(pal.Muted("DUR"), durW)

	rows := make([]string, 0, capacity)
	rows = append(rows, header)

	// The ring is oldest first. Show the newest rows that fit.
	bodyCap := capacity - 1
	start := 0
	if len(reqs) > bodyCap {
		start = len(reqs) - bodyCap
	}
	for _, r := range reqs[start:] {
		row := padVisible(pal.Muted(r.StartedAt.Format("15:04:05")), timeW) + gapStr +
			padVisible(pal.Foreground(padMethod(r.Method, methodW)), methodW) + gapStr +
			padVisible(pal.Foreground(truncate(r.Path, pathW)), pathW) + gapStr +
			padVisible(statusStyle(r.Status, pal)(strconv.Itoa(r.Status)), statusW) + gapStr +
			padLeftVisible(pal.Foreground(humanLatency(r.Duration)), durW)
		rows = append(rows, row)
	}
	// The first body row, if any, counts the hidden older requests.
	if start > 0 && len(rows) > 1 {
		rows[1] = pal.Muted(fmt.Sprintf("…%d earlier", start))
	}
	return rows
}

// padMethod defends the column against a malformed or oversized method.
func padMethod(m string, w int) string {
	if m == "" {
		return "-"
	}
	return truncate(m, w)
}

// statusStyle colors a status code by class. 2xx is primary, 3xx and 4xx are
// warning, and 5xx and other codes are destructive.
func statusStyle(code int, pal Palette) StyleFn {
	switch {
	case code >= 200 && code < 300:
		return pal.Primary
	case code >= 300 && code < 500:
		return pal.Warning
	default:
		return pal.Destructive
	}
}

// humanLatency formats sub-second durations in µs or ms.
func humanLatency(d time.Duration) string {
	switch {
	case d < time.Microsecond:
		return "0µs"
	case d < time.Millisecond:
		return fmt.Sprintf("%dµs", d.Microseconds())
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	case d < 10*time.Second:
		return fmt.Sprintf("%.1fs", d.Seconds())
	default:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
}

// padLeftVisible right-aligns s in a w-wide cell, ignoring ANSI escape
// sequences when measuring width.
func padLeftVisible(s string, w int) string {
	rl := visibleLen(s)
	if rl >= w {
		return s
	}
	return strings.Repeat(" ", w-rl) + s
}

// centeredPanel returns capacity lines with msg vertically and horizontally
// centered. Used for the "Connecting…" / "no live connections" body.
func centeredPanel(msg string, capacity, cols int) []string {
	lines := make([]string, capacity)
	mid := capacity / 2
	inner := max(cols-4, 0)
	pad := max((inner-visibleLen(msg))/2, 0)
	lines[mid] = strings.Repeat(" ", pad) + msg
	return lines
}

// Box drawing.

// boxTop renders:  ┌─[ localport vX ]──[ Connected ][ 1m12s ]─┐
func boxTop(title, status, uptime string, cols int, pal Palette) string {
	if cols < 4 {
		return pal.Border(strings.Repeat("─", cols))
	}
	titleStyled := pal.PrimaryBold(title)
	statusStyled := styleStatusWord(status, pal)
	uptimeStyled := pal.Foreground(uptime)

	leftCapRaw := "┌─[ " + title + " ]"
	rightCapRaw := "[ " + status + " ][ " + uptime + " ]─┐"

	fill := cols - visibleLen(leftCapRaw) - visibleLen(rightCapRaw)
	if fill < 1 {
		over := -fill + 1
		title = truncate(title, max(len(title)-over, 1))
		titleStyled = pal.PrimaryBold(title)
		leftCapRaw = "┌─[ " + title + " ]"
		fill = max(cols-visibleLen(leftCapRaw)-visibleLen(rightCapRaw), 1)
	}
	return pal.Border("┌─[ ") + titleStyled +
		pal.Border(" ]"+strings.Repeat("─", fill)+"[ ") + statusStyled +
		pal.Border(" ][ ") + uptimeStyled + pal.Border(" ]─┐")
}

func styleStatusWord(s string, pal Palette) string {
	switch {
	case strings.HasPrefix(s, "Connected") || strings.HasSuffix(s, "connected"):
		return pal.PrimaryBold(s)
	case strings.HasPrefix(s, "Stopped"):
		return pal.Destructive(s)
	case strings.HasPrefix(s, "Connecting") ||
		strings.HasPrefix(s, "Reconnecting") ||
		strings.HasPrefix(s, "Registering") ||
		strings.HasPrefix(s, "starting"):
		return pal.Warning(s)
	}
	return pal.ForegroundMid(s)
}

func boxBottom(cols int, code string, pal Palette) string {
	if cols < 2 {
		return pal.Border("└┘")
	}
	code = security.SanitizeDisplay(code)
	if code == "" {
		return pal.Border("└" + strings.Repeat("─", cols-2) + "┘")
	}
	rightCapRaw := "[ " + code + " ]─┘"
	fill := cols - 1 - visibleLen(rightCapRaw) // 1 = "└"
	if fill < 1 {
		return pal.Border("└" + strings.Repeat("─", cols-2) + "┘")
	}
	return pal.Border("└"+strings.Repeat("─", fill)+"[ ") +
		pal.ForegroundDim(code) + pal.Border(" ]─┘")
}

// boxDivider renders:  ├─[ live connections ]──────[ N ]─┤
func boxDivider(label, right string, cols int, pal Palette) string {
	if cols < 4 {
		return pal.Border("├" + strings.Repeat("─", cols-2) + "┤")
	}
	leftCapRaw := "├─[ " + label + " ]"
	rightCapRaw := "[ " + right + " ]─┤"
	fill := max(cols-visibleLen(leftCapRaw)-visibleLen(rightCapRaw), 1)
	return pal.Border("├─[ ") + pal.ForegroundDim(label) +
		pal.Border(" ]"+strings.Repeat("─", fill)+"[ ") +
		pal.Foreground(right) + pal.Border(" ]─┤")
}

// boxLine wraps content in │ ... │ with symmetric single-space padding.
// Content is truncated to inner width on overflow; ANSI sequences are
// counted as zero-width via visibleLen.
func boxLine(content string, cols int, pal Palette) string {
	if cols < 2 {
		return pal.Border("││")
	}
	inner := max(cols-4, 0)
	visible := visibleLen(content)
	if visible > inner {
		content = truncate(stripANSI(content), inner)
		visible = visibleLen(content)
	}
	pad := max(inner-visible, 0)
	return pal.Border("│") + " " + content + strings.Repeat(" ", pad) + " " + pal.Border("│")
}

// ANSI-aware string helpers.

func visibleLen(s string) int {
	n := 0
	inEsc := false
	for _, r := range s {
		if inEsc {
			if isCSITerm(r) {
				inEsc = false
			}
			continue
		}
		if r == 0x1b {
			inEsc = true
			continue
		}
		n++
	}
	return n
}

func stripANSI(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inEsc := false
	for _, r := range s {
		if inEsc {
			if isCSITerm(r) {
				inEsc = false
			}
			continue
		}
		if r == 0x1b {
			inEsc = true
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isCSITerm(r rune) bool {
	switch r {
	case 'm', 'H', 'r', 'K', 'J', 'h', 'l':
		return true
	}
	return false
}

// wrapPlain word-wraps s to lines no wider than w runes. Tokens longer
// than w are hard-broken. Returns at least one line.
func wrapPlain(s string, w int) []string {
	if w <= 0 {
		return []string{""}
	}
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	var (
		lines []string
		cur   strings.Builder
		curW  int
	)
	flush := func() {
		lines = append(lines, cur.String())
		cur.Reset()
		curW = 0
	}
	for _, word := range words {
		for visibleLen(word) > w {
			runes := []rune(word)
			if curW > 0 {
				flush()
			}
			lines = append(lines, string(runes[:w]))
			word = string(runes[w:])
		}
		add := visibleLen(word)
		if curW == 0 {
			cur.WriteString(word)
			curW = add
			continue
		}
		if curW+1+add > w {
			flush()
			cur.WriteString(word)
			curW = add
			continue
		}
		cur.WriteByte(' ')
		cur.WriteString(word)
		curW += 1 + add
	}
	if curW > 0 {
		flush()
	}
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
}

func truncate(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n == 1 {
		return string(r[:1])
	}
	return string(r[:n-1]) + "…"
}

func padVisible(s string, w int) string {
	rl := visibleLen(s)
	if rl >= w {
		return s
	}
	return s + strings.Repeat(" ", w-rl)
}

// HumanDuration formats durations as 3s, 1m12s or 1h04m, rounded to seconds.
func HumanDuration(d time.Duration) string {
	if d < time.Second {
		return "0s"
	}
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		m := int(d.Minutes())
		s := int(d.Seconds()) - m*60
		return fmt.Sprintf("%dm%02ds", m, s)
	}
	h := int(d.Hours())
	m := int(d.Minutes()) - h*60
	return fmt.Sprintf("%dh%02dm", h, m)
}

// renderDeviceLog renders a fleet device's bottom panel, oldest first.
// Connection and request rows share one log, so they keep their order.
//
//	TIME      PORT      EVENT                      STATUS   DUR    BYTES
//	15:04:05  tcp 502   open  203.0.113.4 gw-ci                        -
//	15:04:06  http 80   GET /health                 200     3ms   1.2 KB
//	15:04:12  tcp 502   close 203.0.113.4 gw-ci             7s    1.4 MB
func renderDeviceLog(ts tState, capacity, cols int, pal Palette) []string {
	if capacity <= 0 || len(ts.events) == 0 {
		return nil
	}
	protocols := make(map[uint16]string, len(ts.ports))
	for _, p := range ts.ports {
		protocols[p.Port] = p.Protocol
	}

	innerW := max(cols-4, 20)
	const timeW, portW, statusW, durW, byteW, gap = 8, 9, 6, 7, 9, 2
	eventW := max(innerW-timeW-portW-statusW-durW-byteW-gap*5, 12)
	gapStr := strings.Repeat(" ", gap)

	header := padVisible(pal.Muted("TIME"), timeW) + gapStr +
		padVisible(pal.Muted("PORT"), portW) + gapStr +
		padVisible(pal.Muted("EVENT"), eventW) + gapStr +
		padVisible(pal.Muted("STATUS"), statusW) + gapStr +
		padLeftVisible(pal.Muted("DUR"), durW) + gapStr +
		padLeftVisible(pal.Muted("BYTES"), byteW)

	rows := make([]string, 0, capacity)
	rows = append(rows, header)

	bodyCap := capacity - 1
	start := 0
	if len(ts.events) > bodyCap {
		start = len(ts.events) - bodyCap
	}
	for _, ev := range ts.events[start:] {
		rows = append(rows, deviceLogRow(ev, protocols, pal, eventW,
			timeW, portW, statusW, durW, byteW, gapStr))
	}
	if start > 0 && len(rows) > 1 {
		rows[1] = pal.Muted(fmt.Sprintf("…%d earlier", start))
	}
	return rows
}

func deviceLogRow(
	ev devEvent, protocols map[uint16]string, pal Palette, eventW int,
	timeW, portW, statusW, durW, byteW int, gapStr string,
) string {
	port := "-"
	if ev.port > 0 {
		port = strconv.FormatUint(uint64(ev.port), 10)
		if proto, ok := protocols[ev.port]; ok {
			port = proto + " " + port
		}
	}

	event, status := pal.Foreground(truncate(deviceEventText(ev), eventW)), ""
	switch {
	case ev.err != "":
		event = pal.Destructive(truncate(deviceEventText(ev), eventW))
	case ev.kind == devRequest:
		status = statusStyle(ev.status, pal)(strconv.Itoa(ev.status))
	}

	// Requests show latency, connections show duration.
	dur, bytes := "", ""
	switch ev.kind {
	case devRequest:
		dur = humanLatency(ev.dur)
	case devConnClose:
		dur = HumanDuration(ev.dur)
		bytes = HumanBytes(ev.bytes)
	}

	return padVisible(pal.Muted(ev.at.Format("15:04:05")), timeW) + gapStr +
		padVisible(pal.ForegroundMid(truncate(port, portW)), portW) + gapStr +
		padVisible(event, eventW) + gapStr +
		padVisible(status, statusW) + gapStr +
		padLeftVisible(pal.Foreground(dur), durW) + gapStr +
		padLeftVisible(pal.Primary(bytes), byteW)
}

// deviceEventText returns the EVENT column, the consumer or the request.
func deviceEventText(ev devEvent) string {
	if ev.kind == devRequest {
		path := ev.path
		if path == "" {
			path = "-"
		}
		return padMethod(ev.method, 7) + " " + path
	}

	verb := "open "
	if ev.kind == devConnClose {
		verb = "close"
	}
	remote := ev.remote
	if remote == "" {
		remote = "-"
	} else if host, _, err := net.SplitHostPort(remote); err == nil && host != "" {
		remote = host
	}
	text := verb + " " + remote
	if ev.consumer != "" {
		text += " " + ev.consumer
	}
	if ev.err != "" {
		text += ": " + ev.err
	}
	return text
}
