// Command rotatecheck runs the IdP metadata rotation acceptance drill.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ory/hydra/v2/idpmetadata"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("idp-metadata-rotatecheck", flag.ContinueOnError)
	flags.SetOutput(stderr)

	cfg := idpmetadata.DefaultDrillConfig()
	var asJSON bool
	flags.IntVar(&cfg.Tenants, "tenants", cfg.Tenants, "Number of isolated tenants to rotate.")
	flags.IntVar(&cfg.Rounds, "rounds", cfg.Rounds, "Successful rotations per tenant.")
	flags.IntVar(&cfg.LoginWorkers, "login-workers", cfg.LoginWorkers, "Concurrent login verification workers.")
	flags.IntVar(&cfg.RefreshConcurrency, "refresh-concurrency", cfg.RefreshConcurrency, "Concurrent Refresh callers per rotation.")
	flags.Float64Var(&cfg.MinSuccessRate, "min-success-rate", cfg.MinSuccessRate, "Minimum accepted login success rate.")
	flags.DurationVar(&cfg.GracePeriod, "grace-period", cfg.GracePeriod, "How long previous certificates remain trusted.")
	flags.DurationVar(&cfg.RefreshTimeout, "refresh-timeout", cfg.RefreshTimeout, "Per-refresh budget; values above 60s are clamped.")
	flags.BoolVar(&cfg.InjectFailures, "inject-failures", cfg.InjectFailures, "Inject HTTP 500 and malformed metadata failures.")
	flags.BoolVar(&asJSON, "json", false, "Print the report as JSON.")
	flags.Usage = func() {
		fmt.Fprintf(stderr, "Usage: %s [flags]\n\nRuns an offline loopback IdP metadata rotation drill.\n\nFlags:\n", os.Args[0])
		flags.PrintDefaults()
	}

	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	report, err := idpmetadata.RunDrill(ctx, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "IDP_METADATA_ROTATE_ERROR: %v\n", err)
		if report != nil && asJSON {
			_ = json.NewEncoder(stdout).Encode(report)
		}
		return 1
	}

	if asJSON {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(report); err != nil {
			fmt.Fprintf(stderr, "encode report: %v\n", err)
			return 1
		}
		return 0
	} else {
		fmt.Fprintf(stdout, "IdP metadata rotation drill\n")
		for _, check := range report.Checks {
			fmt.Fprintf(stdout, "- %s\n", check)
		}
		fmt.Fprintf(stdout, "final generations: %v\n", report.FinalGenerations)
		if report.FirstLoginError != "" {
			fmt.Fprintf(stdout, "first login error: %s\n", report.FirstLoginError)
		}
	}

	if !report.OK {
		fmt.Fprintln(stderr, "IDP_METADATA_ROTATE_FAILED")
		return 1
	}
	fmt.Fprintln(stdout, "IDP_METADATA_ROTATION_OK")
	return 0
}
