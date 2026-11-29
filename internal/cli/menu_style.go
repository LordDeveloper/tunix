package cli

import (
	"fmt"
	"strings"
)

const menuLogo = `██████  ██  ██  ██   ██  ██████  ██  ██
  ██    ██  ██  ███  ██    ██     ████
  ██    ██  ██  ██ █ ██    ██      ██
  ██    ██  ██  ██  ███    ██     ████
  ██     ████   ██   ██  ██████  ██  ██`

var menuColors = []int{96, 93, 95, 92, 94, 37}

func (s screen) drawMenu(title string, choices []string, index int) {
	out := s.app.out
	fmt.Fprint(out, "\x1b[2J\x1b[H\x1b[1;96m")
	for _, line := range strings.Split(menuLogo, "\n") {
		fmt.Fprintf(out, " %s\r\n", line)
	}
	fmt.Fprint(out, "\x1b[0m\r\n\x1b[33m ─────────────────────────────────────────\x1b[0m\r\n")
	fmt.Fprintf(out, " Version   \x1b[1;92m%s\x1b[0m\r\n", s.app.version)
	fmt.Fprint(out, "\x1b[33m ─────────────────────────────────────────\x1b[0m\r\n\r\n")
	heading, details, _ := strings.Cut(title, "\n")
	fmt.Fprintf(out, " \x1b[1;97m%s\x1b[0m\r\n", heading)
	for line := range strings.SplitSeq(details, "\n") {
		if line != "" {
			fmt.Fprintf(out, " %s\r\n", line)
		}
	}
	fmt.Fprint(out, "\r\n")
	for i, item := range choices {
		if i == index {
			fmt.Fprintf(out, " \x1b[1;30;106m › %d) %s \x1b[0m\r\n", i+1, item)
		} else {
			fmt.Fprintf(out, "   \x1b[%dm%d) %s\x1b[0m\r\n", menuColors[i%len(menuColors)], i+1, item)
		}
	}
	fmt.Fprint(out, "\r\n \x1b[90m↑/↓  Move   Enter  Select   q  Back/Exit\x1b[0m\r\n")
}
