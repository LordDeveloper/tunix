package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"regexp"
	"time"

	"errors"
	"fmt"
	"golang.org/x/term"
	"io"
	"strconv"
	"strings"
)

func (t Tunnel) followLogs(ctx context.Context, role string, stdout, stderr io.Writer) error {
	var properties strings.Builder
	if err := command(ctx, &properties, stderr, "systemctl", "show", "--property=MainPID", "--property=InvocationID", t.Unit(role)); err != nil {
		return err
	}
	var pid, invocation string
	for _, line := range strings.Split(properties.String(), "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "MainPID":
			pid = value
		case "InvocationID":
			invocation = value
		}
	}
	if invocation == "" || strings.Trim(invocation, "0") == "" {
		return errors.New("no process log buffer is available")
	}
	args := []string{"--no-pager", "--output=json", "--output-fields=MESSAGE,__REALTIME_TIMESTAMP", "--all", "--lines=25", "_SYSTEMD_INVOCATION_ID=" + invocation}
	if n, err := strconv.ParseUint(pid, 10, 32); err == nil && n != 0 {
		args = append(args, "--follow", "_PID="+pid)
	}
	file, ok := stdout.(*os.File)
	viewer := &logViewer{out: stdout, color: ok && term.IsTerminal(int(file.Fd())) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"}
	if err := command(ctx, viewer, stderr, "journalctl", args...); err != nil && ctx.Err() == nil {
		return fmt.Errorf("read process logs: %w", err)
	}
	return nil
}

type logViewer struct {
	out     io.Writer
	pending bytes.Buffer
	color   bool
}

func (v *logViewer) Write(p []byte) (int, error) {
	size := len(p)
	for len(p) > 0 {
		line, rest, complete := bytes.Cut(p, []byte{'\n'})
		v.pending.Write(line)
		if !complete {
			break
		}
		if _, err := io.WriteString(v.out, v.format(v.pending.String())); err != nil {
			return 0, err
		}
		v.pending.Reset()
		p = rest
	}
	return size, nil
}

var logField = regexp.MustCompile(`^([^= ]+)=("(?:\\.|[^"\\])*"|[^ ]*)(?: +|$)`)

func (v *logViewer) format(line string) string {
	var record struct {
		Message string `json:"MESSAGE"`
		Micros  string `json:"__REALTIME_TIMESTAMP"`
	}
	message := line
	stamp := ""
	level := "INFO"
	if json.Unmarshal([]byte(line), &record) == nil {
		message = record.Message
		if us, err := strconv.ParseInt(record.Micros, 10, 64); err == nil {
			stamp = time.UnixMicro(us).Local().Format("06-01-02 15:04:05")
		}
	}
	var details []string
	if strings.HasPrefix(message, "time=") {
		remaining := message
		for len(remaining) > 0 {
			field := logField.FindStringSubmatch(remaining)
			if field == nil {
				details = append(details, remaining)
				break
			}
			remaining = remaining[len(field[0]):]
			val := field[2]
			if decoded, err := strconv.Unquote(val); err == nil {
				val = decoded
			}
			switch field[1] {
			case "time":
				if ts, err := time.Parse(time.RFC3339Nano, val); err == nil {
					stamp = ts.Format("06-01-02 15:04:05")
				}
			case "level":
				level = val
			case "msg":
				message = val
			default:
				details = append(details, field[1]+"="+val)
			}
		}
	}
	sep := "  "
	if level == "WARN" || level == "ERROR" {
		sep = "\n"
	}
	continuation := "\n│                         "
	if message == "tunnel counters" {
		message = formatCounters(details)
		continuation = "\n│   "
	} else if len(details) > 0 {
		message += sep + strings.Join(details, sep)
	}
	message = strings.Map(func(r rune) rune {
		if r < ' ' && r != '\n' && r != '\t' || r == 127 {
			return '�'
		}
		return r
	}, message)
	label := fmt.Sprintf("%-5s", level)
	if v.color {
		color := map[string]string{"WARN": "33", "INFO": "32", "ERROR": "31", "DEBUG": "36"}[level]
		if color != "" {
			label = "\x1b[" + color + "m" + label + "\x1b[0m"
		}
		stamp = "\x1b[90m" + stamp + "\x1b[0m"
	}
	return "▶ " + stamp + " " + label + " " + strings.ReplaceAll(message, "\n", continuation) + "\n"
}
