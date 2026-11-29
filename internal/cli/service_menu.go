package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

func (s screen) serviceMenu(ctx context.Context) error {
	choices := []string{"Restart", "Start", "Stop", "Back"}
	for ctx.Err() == nil {
		choice, err := s.choose(ctx, "Service · All tunnels", choices)
		if err != nil {
			return err
		}
		if choice < 0 || choice == len(choices)-1 {
			return nil
		}
		s.result(ctx, s.app.allServices(ctx, strings.ToLower(choices[choice])))
	}
	return nil
}

func (a *App) allServices(ctx context.Context, action string) error {
	switch action {
	case "start", "stop", "restart":
	default:
		return usage
	}
	names, err := a.store.List()
	if err != nil {
		return err
	}
	attempted, completed := 0, 0
	var failures []error
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		t, err := a.store.Open(name)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		for _, role := range []string{"server", "client"} {
			if !t.Has(role) {
				continue
			}
			attempted++
			if action == "start" {
				err = t.StartInBackground(ctx, role, a.out, a.errOut)
			} else {
				err = t.Service(ctx, role, action, a.out, a.errOut)
			}
			if err != nil {
				failures = append(failures, fmt.Errorf("%s (%s): %w", name, role, err))
				continue
			}
			completed++
		}
	}
	if attempted == 0 && len(failures) == 0 {
		fmt.Fprintln(a.out, "No managed tunnel services.")
	} else {
		fmt.Fprintf(a.out, "%s accepted for %d of %d tunnel services.\n", action, completed, attempted)
	}
	return errors.Join(failures...)
}
