package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/LordDeveloper/tunix/internal/manager"
	"github.com/LordDeveloper/tunix/internal/tunnel"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

type screen struct {
	app      *App
	input    *bufio.Reader
	terminal *os.File
}

func (a *App) menu(ctx context.Context) error {
	s := screen{app: a, input: bufio.NewReader(a.in)}
	in, inOK := a.in.(*os.File)
	out, outOK := a.out.(*os.File)
	if inOK && outOK && term.IsTerminal(int(in.Fd())) && term.IsTerminal(int(out.Fd())) && os.Getenv("TERM") != "dumb" {
		s.terminal = in
	}
	for ctx.Err() == nil {
		choice, err := s.choose(ctx, "Main menu", []string{"Manage Tunnels", "Create Tunnel", "Join tunnel", "Service", "Update", "Exit"})
		if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
			return nil
		}
		if err != nil {
			return err
		}
		switch choice {
		case 0:
			err = s.manage(ctx)
			if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
				return nil
			}
			if err != nil {
				return err
			}
		case 1:
			var name string
			suggested := "tunnel-" + strings.ToLower(rand.Text()[:10])
			name, err = s.prompt(ctx, "Tunnel name ["+suggested+"]")
			if err == nil {
				if name == "" {
					name = suggested
				}
				var transport int
				options := []string{"tcp", "tcpmux", "Back"}
				transport, err = s.choose(ctx, "Transport", options)
				if err == nil && transport >= 0 && transport < 2 {
					var port, host string
					port, err = s.prompt(ctx, "Tunnel port [automatic]")
					if err == nil {
						suggested := defaultServerIP()
						label := "Server IP or hostname"
						if suggested != "" {
							label += " [" + suggested + "]"
						}
						host, err = s.prompt(ctx, label)
						if err == nil && host == "" {
							host = suggested
							if host == "" {
								err = errors.New("enter the server IP or hostname")
							}
						}
					}
					if err == nil {
						var octets [2]byte
						rand.Read(octets[:])
						suggested := fmt.Sprintf("10.%d.%d.%d/30", octets[0], octets[1], (octets[0]^octets[1])&252)
						subnet, promptErr := s.prompt(ctx, "Private IPv4 subnet (blank = disabled, auto = "+suggested+")")
						err = promptErr
						if err == nil {
							if subnet == "auto" {
								subnet = suggested
							}
							err = a.create(ctx, name, options[transport], port, host, subnet)
						}
					}
				}
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			s.result(ctx, err)
		case 2:
			link, err := s.promptJoinLink(ctx)
			if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
				return nil
			}
			if err == nil && link != "" {
				err = a.Run(ctx, []string{"join", link})
			}
			s.result(ctx, err)
		case 3:
			err = s.serviceMenu(ctx)
			if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
				return nil
			}
			if err != nil {
				return err
			}
		case 4:
			err = a.Run(ctx, []string{"update"})
			s.result(ctx, err)
			if err == nil {
				return nil
			}
		default:
			return nil
		}
	}
	return nil
}

func (s screen) manage(ctx context.Context) error {
	for ctx.Err() == nil {
		names, err := s.app.store.List()
		if err != nil {
			s.result(ctx, err)
			return nil
		}
		if len(names) == 0 {
			fmt.Fprintln(s.app.out, "No managed tunnels. Use Create Tunnel to add one.")
			s.result(ctx, nil)
			return nil
		}
		selected, err := s.choose(ctx, "Manage Tunnels", append(names, "Back"))
		if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
			return err
		}
		if err != nil {
			return err
		}
		if selected < 0 || selected == len(names) {
			return nil
		}
		if err := s.manageTunnel(ctx, names[selected]); err != nil {
			return err
		}
	}
	return nil
}

func (s screen) manageTunnel(ctx context.Context, name string) error {
	t, err := s.app.store.Open(name)
	if err != nil {
		s.result(ctx, err)
		return nil
	}
	roles := []string{}
	for _, role := range []string{"server", "client"} {
		if t.Has(role) {
			roles = append(roles, role)
		}
	}
	if len(roles) == 0 {
		s.result(ctx, errors.New("no valid tunnel configuration"))
		return nil
	}
	role := roles[0]
	if len(roles) > 1 {
		choice, err := s.choose(ctx, "Select tunnel role", []string{"server", "client", "Back"})
		if err != nil {
			return err
		}
		if choice < 0 || choice >= len(roles) {
			return nil
		}
		role = roles[choice]
	}
	config := t.Config
	options := []string{"Edit tunnel", "View logs", "Stop/Start", "Status"}
	if role == "server" {
		options = append(options, "Get join link", "TLS Certificates")
	} else {
		config = t.ClientConfig
	}
	options = append(options, "Restart", "Delete", "Back")
	for ctx.Err() == nil {
		var details strings.Builder
		if err := t.Details(ctx, role, &details); err != nil {
			fmt.Fprintf(&details, "Details unavailable: %v", err)
		}
		title := "Tunnel " + name + " (" + role + ")\n" + strings.TrimSpace(details.String())
		choice, err := s.choose(ctx, title, options)
		if err != nil {
			return err
		}
		if choice < 0 {
			return nil
		}
		switch options[choice] {
		case "Edit tunnel":
			if err := s.editTunnel(ctx, t, role, config); err != nil {
				s.result(ctx, err)
			}
			continue
		case "View logs":
			if err := s.viewLogs(ctx, t, role); err != nil {
				s.result(ctx, err)
			}
			continue
		case "Stop/Start":
			err = t.Service(ctx, role, "toggle", s.app.out, s.app.errOut)
		case "Status":
			err = t.Service(ctx, role, "status", s.app.out, s.app.errOut)
		case "Restart":
			err = t.Service(ctx, role, strings.ToLower(options[choice]), s.app.out, s.app.errOut)
		case "Get join link":
			err = s.app.Run(ctx, []string{"link", name})
		case "TLS Certificates":
			if err := s.certificates(ctx, name); err != nil {
				return err
			}
			continue
		case "Delete":
			answer, promptErr := s.prompt(ctx, "Delete "+name+" ("+role+")? [y/N]")
			if promptErr != nil {
				return promptErr
			}
			if strings.EqualFold(answer, "y") {
				if err := t.Delete(ctx, role, s.app.errOut); err != nil {
					s.result(ctx, err)
					continue
				}
				fmt.Fprintf(s.app.out, "Tunnel %s (%s) deleted.\n", name, role)
				s.result(ctx, nil)
				return nil
			}
			continue
		default:
			return nil
		}
		s.result(ctx, err)
	}
	return nil
}

func (s screen) editTunnel(ctx context.Context, t manager.Tunnel, role, config string) error {
	before, err := os.ReadFile(config)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "nano", "--", config)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s.app.in, s.app.out, s.app.errOut
	if err := cmd.Run(); err != nil {
		return err
	}
	after, err := os.ReadFile(config)
	if err != nil {
		return err
	}
	if bytes.Equal(before, after) {
		return nil
	}
	if role == "server" {
		err = tunnel.ValidateServerConfig(t.Config, t.Layout())
	} else {
		err = tunnel.ValidateClientConfig(t.Name, after)
	}
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	return t.Service(ctx, role, "restart", s.app.out, s.app.errOut)
}

func (s screen) certificates(ctx context.Context, name string) error {
	choices := []string{"Show or generate pinned certificate", "Rotate pinned certificate", "Back"}
	for ctx.Err() == nil {
		choice, err := s.choose(ctx, "TLS Certificates — "+name, choices)
		if err != nil {
			return err
		}
		args := []string{"tls", "generate", name}
		switch choice {
		case 0:
		case 1:
			confirm, err := s.choose(ctx, "Rotate pinned certificate? Restart the server and share a new join link afterward.", []string{"Cancel", "Rotate"})
			if err != nil {
				return err
			}
			if confirm != 1 {
				continue
			}
			args = append(args, "--rotate")
		default:
			return nil
		}
		s.result(ctx, s.app.Run(ctx, args))
	}
	return nil
}

func (s screen) result(ctx context.Context, err error) {
	if err != nil {
		fmt.Fprintln(s.app.errOut, err)
	}
	if s.terminal != nil {
		s.prompt(ctx, "Press Enter to continue")
	}
}

func (s screen) promptJoinLink(ctx context.Context) (string, error) {
	if s.terminal == nil || s.input.Buffered() > 0 {
		return s.prompt(ctx, "Join link")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	fmt.Fprint(s.app.out, "Join link: ")
	data, err := term.ReadPassword(int(s.terminal.Fd()))
	fmt.Fprintln(s.app.out)
	return strings.TrimSpace(string(data)), err
}

func (s screen) prompt(ctx context.Context, label string) (string, error) {
	fmt.Fprintf(s.app.out, "%s: ", label)
	if err := s.awaitInput(ctx); err != nil {
		return "", err
	}
	line, err := s.input.ReadString('\n')
	return strings.TrimSpace(line), err
}

func (s screen) awaitInput(ctx context.Context) error {
	if s.terminal == nil || s.input.Buffered() != 0 {
		return ctx.Err()
	}
	poll := []unix.PollFd{{Fd: int32(s.terminal.Fd()), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		n, err := unix.Poll(poll, 150)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n != 0 {
			return nil
		}
	}
	return ctx.Err()
}

func (s screen) choose(ctx context.Context, title string, choices []string) (int, error) {
	if s.terminal == nil {
		return s.numbered(ctx, title, choices)
	}
	old, err := term.MakeRaw(int(s.terminal.Fd()))
	if err != nil {
		return -1, err
	}
	defer term.Restore(int(s.terminal.Fd()), old)
	index := 0
	for {
		s.drawMenu(title, choices, index)
		if err := s.awaitInput(ctx); err != nil {
			return -1, err
		}
		key, err := s.input.ReadByte()
		if err != nil {
			return -1, err
		}
		switch key {
		case '\r', '\n':
			return index, nil
		case 'q', 3, 4:
			return -1, nil
		case 'k':
			index = (index + len(choices) - 1) % len(choices)
		case 'j':
			index = (index + 1) % len(choices)
		case 27:
			if s.input.Buffered() >= 2 {
				seq, _ := s.input.Peek(2)
				if seq[0] == '[' {
					s.input.Discard(2)
					if seq[1] == 'A' {
						index = (index + len(choices) - 1) % len(choices)
					}
					if seq[1] == 'B' {
						index = (index + 1) % len(choices)
					}
				}
			}
		}
	}
}

func (s screen) numbered(ctx context.Context, title string, choices []string) (int, error) {
	fmt.Fprintf(s.app.out, "\nTUNIX %s\n%s\n", s.app.version, title)
	for i, item := range choices {
		fmt.Fprintf(s.app.out, "%d) %s\n", i+1, item)
	}
	for {
		value, err := s.prompt(ctx, "Select a number or q")
		if err != nil {
			return -1, err
		}
		if value == "q" {
			return -1, nil
		}
		if n, err := strconv.Atoi(value); err == nil && n > 0 && n <= len(choices) {
			return n - 1, nil
		}
	}
}
