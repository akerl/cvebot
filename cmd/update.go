package cmd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/akerl/cvebot/message"
	"github.com/akerl/cvebot/nvd"
	"github.com/akerl/cvebot/stamp"
)

func configDir() (string, error) {
	home, err := os.UserHomeDir()
	return filepath.Join(home, ".config", "cvebot"), err
}

func getConfig(dir string) (*viper.Viper, error) {
	c := viper.New()
	c.SetConfigFile(filepath.Join(dir, "config.yml"))
	err := c.ReadInConfig()
	return c, err
}

type updater struct {
	nvd     *nvd.Client
	slack   *message.Client
	stamp   *stamp.Stamp
	noop    bool
	verbose bool
}

func (u *updater) logf(format string, args ...any) {
	if u.verbose {
		fmt.Printf(format+"\n", args...)
	}
}

func (u *updater) run(ctx context.Context) error {
	now := time.Now()
	if u.stamp.Last.IsZero() {
		return u.initStamp(now)
	}

	u.logf("last_change: %s", u.stamp.Last)
	changes, err := u.nvd.Changes(ctx, u.stamp.Last, now)
	if err != nil {
		return err
	}
	for _, change := range changes {
		if err := u.handle(ctx, change); err != nil {
			return err
		}
	}
	return nil
}

func (u *updater) initStamp(now time.Time) error {
	u.logf("no previous stamp, starting from now")
	if u.noop {
		return nil
	}
	u.stamp.Last = now.Truncate(time.Millisecond)
	return u.stamp.Save()
}

func (u *updater) handle(ctx context.Context, change nvd.Change) error {
	if u.stamp.Seen(change) {
		return nil
	}
	text := message.Format(change)
	u.logf("%s", text)
	if u.noop {
		return nil
	}
	if err := u.slack.Post(ctx, text); err != nil {
		return err
	}
	return u.stamp.Record(change)
}

func updateRunner(cmd *cobra.Command, _ []string) error {
	flags := cmd.Flags()

	noop, err := flags.GetBool("noop")
	if err != nil {
		return err
	}

	verbose, err := flags.GetBool("verbose")
	if err != nil {
		return err
	}

	dir, err := configDir()
	if err != nil {
		return err
	}

	c, err := getConfig(dir)
	if err != nil {
		return err
	}

	l, err := stamp.Lock(dir)
	if err != nil {
		return err
	}
	defer l.Close()

	s, err := stamp.Load(dir)
	if err != nil {
		return err
	}

	u := &updater{
		nvd: nvd.NewClient(c.GetString("nvd.api_key")),
		slack: message.NewClient(
			c.GetString("slack.bot_token"),
			c.GetString("slack.channel"),
		),
		stamp:   s,
		noop:    noop,
		verbose: verbose,
	}
	u.slack.Logf = u.logf
	return u.run(context.Background())
}

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Run an update based on the provided configuration",
	RunE:  updateRunner,
}

func init() {
	rootCmd.AddCommand(updateCmd)
	updateCmd.Flags().BoolP("noop", "n", false, "Don't actually post")
	updateCmd.Flags().BoolP("verbose", "v", false, "Verbose logging")
}
