package main

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/trustabl/trustabl/internal/selfupdate"
	"github.com/trustabl/trustabl/internal/telemetry"
)

// updateStatePath is a small file next to telemetry.json that rate-limits the
// automatic check to once a day. Empty when the home dir is unknown.
func updateStatePath() string {
	p, err := telemetry.DefaultConfigPath()
	if err != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(p), "update-check.json")
}

// updater bundles what an update run needs, so tests can swap each part.
type updater struct {
	client     *selfupdate.Client
	current    string
	exe        string
	method     selfupdate.Method
	statePath  string
	now        func() time.Time
	checkTO    time.Duration
	downloadTO time.Duration
}

func newUpdater() (*updater, error) {
	exe, err := selfupdate.Executable()
	if err != nil {
		return nil, err
	}
	return &updater{
		client:     &selfupdate.Client{},
		current:    version,
		exe:        exe,
		method:     selfupdate.DetectMethod(exe, selfupdate.InContainer()),
		statePath:  updateStatePath(),
		now:        time.Now,
		checkTO:    3 * time.Second,
		downloadTO: 2 * time.Minute,
	}, nil
}

// maybeAutoUpdate runs the automatic once-a-day check after an interactive
// scan. It never fails the scan: every error is swallowed or reduced to one
// hint line on w (stderr, so stdout stays machine-clean).
func maybeAutoUpdate(w io.Writer, interactive bool) {
	if !interactive || selfupdate.Disabled() {
		return
	}
	u, err := newUpdater()
	if err != nil {
		return
	}
	u.auto(w)
}

func (u *updater) auto(w io.Writer) {
	if u.statePath == "" || !selfupdate.Valid(u.current) { // dev builds never auto-update
		return
	}
	selfupdate.CleanupOld(u.exe)
	st := selfupdate.LoadState(u.statePath)
	if !st.Due(u.now()) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), u.checkTO)
	latest, err := u.client.Latest(ctx)
	cancel()
	// Record the attempt even on failure, so an offline machine is not
	// re-checked (and slowed) on every scan.
	_ = selfupdate.SaveState(u.statePath, selfupdate.State{CheckedAt: u.now(), Latest: latest})
	if err != nil || !selfupdate.Newer(latest, u.current) {
		return
	}
	u.install(w, latest)
}

// install updates a direct install, or prints the upgrade command for a
// package-managed one.
func (u *updater) install(w io.Writer, latest string) error {
	if u.method != selfupdate.Direct {
		fmt.Fprintf(w, "Trustabl %s is available (you have %s). To upgrade: %s\n",
			trimV(latest), trimV(u.current), u.method.UpgradeHint())
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), u.downloadTO)
	defer cancel()
	bin, err := u.client.Download(ctx, latest)
	if err == nil {
		err = selfupdate.Replace(u.exe, bin)
	}
	if err != nil {
		fmt.Fprintf(w, "Trustabl %s is available (you have %s), but the update failed: %v. Run \"trustabl update\" to retry.\n",
			trimV(latest), trimV(u.current), err)
		return err
	}
	fmt.Fprintf(w, "Updated Trustabl %s -> %s. (Set %s=1 to turn automatic updates off.)\n",
		trimV(u.current), trimV(latest), selfupdate.DisableEnv)
	return nil
}

func trimV(v string) string {
	if len(v) > 0 && v[0] == 'v' {
		return v[1:]
	}
	return v
}

func newUpdateCommand(tel *telemetry.Client) *cobra.Command {
	var checkOnly bool
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Update Trustabl to the latest release",
		Long: `Check GitHub for the latest Trustabl release and, for a binary installed from
a release archive, replace this binary with it after verifying its checksum.

Homebrew, Scoop, Snap, npm and container installs are managed by their package
manager: for those, the command prints the upgrade command to run instead.

Interactive scans also run this check automatically, at most once a day. CI
runs and integrations never update automatically. Set ` + selfupdate.DisableEnv + `=1 to turn
the automatic check off.`,
		Example: "  trustabl update\n  trustabl update --check",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if tel != nil {
				tel.Track("command.run", map[string]any{"command": "update"})
			}
			u, err := newUpdater()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			selfupdate.CleanupOld(u.exe)
			if !selfupdate.Valid(u.current) {
				return fmt.Errorf("this is a development build (%s); install a release to use trustabl update", u.current)
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			latest, err := u.client.Latest(ctx)
			cancel()
			if err != nil {
				return fmt.Errorf("could not check for updates: %w", err)
			}
			if u.statePath != "" {
				_ = selfupdate.SaveState(u.statePath, selfupdate.State{CheckedAt: u.now(), Latest: latest})
			}
			if !selfupdate.Newer(latest, u.current) {
				fmt.Fprintf(out, "Trustabl %s is up to date (latest release %s).\n", trimV(u.current), trimV(latest))
				return nil
			}
			if checkOnly {
				fmt.Fprintf(out, "Trustabl %s is available (you have %s).\n", trimV(latest), trimV(u.current))
				return nil
			}
			return u.install(out, latest)
		},
	}
	cmd.Flags().BoolVar(&checkOnly, "check", false, "only report whether a newer release exists")
	return cmd
}
