package main

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/mrbagir/qxray/internal/config"
	"github.com/mrbagir/qxray/internal/provider"
	"github.com/mrbagir/qxray/internal/report"
)

func runDiscover(args []string) error {
	fset := flag.NewFlagSet("discover", flag.ExitOnError)
	var cf commonFlags
	cf.bind(fset, false, false, false)
	ns := fset.String("ns", "", "Optional Kubernetes namespace override")
	filter := fset.String("filter", "", "Optional regex/OR filter across databases, tables, deployments, and queues")
	_ = fset.Parse(reorderFlags(fset, args))
	if err := cf.validate(false); err != nil {
		return err
	}

	cfg, err := config.Load(cf.envFile)
	if err != nil {
		return err
	}
	envName := resolveEnvFlag(cfg, cf.env)
	chain := provider.NewChain(cfg.Profile(envName))
	defer chain.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	res := chain.Discover(ctx, *ns, *filter)
	if cf.format == "json" {
		out, err := report.FormatJSON(res, true)
		if err != nil {
			return err
		}
		fmt.Println(out)
		return nil
	}

	fmt.Printf("qxray discover | env=%s | namespace=%s", res.Env, res.Namespace)
	if res.Filter != "" {
		fmt.Printf(" | filter=%s", res.Filter)
	}
	fmt.Println()
	if len(res.Databases) > 0 {
		fmt.Printf("\n[DATABASES (%s, %d)]\n", res.DBDriver, len(res.Databases))
		for _, db := range res.Databases {
			fmt.Printf("  - %s\n", db)
		}
	}
	if len(res.DBTables) > 0 {
		fmt.Printf("\n[DB TABLES (%s, %d)]\n", res.DBDriver, len(res.DBTables))
		for _, t := range res.DBTables {
			fmt.Printf("  - %s\n", t)
		}
	}
	if len(res.K8sDeployments) > 0 {
		fmt.Printf("\n[K8S DEPLOYMENTS (%d)]\n", len(res.K8sDeployments))
		for _, d := range res.K8sDeployments {
			fmt.Printf("  - %s\n", d)
		}
	}
	if len(res.RabbitQueues) > 0 {
		fmt.Printf("\n[RABBITMQ QUEUES (%d)]\n", len(res.RabbitQueues))
		for _, q := range res.RabbitQueues {
			fmt.Printf("  - %s\n", q)
		}
	}
	if len(res.Errors) > 0 {
		fmt.Printf("\n[ERRORS]\n  - %s\n", strings.Join(res.Errors, "\n  - "))
	}
	if len(res.Databases) == 0 && len(res.DBTables) == 0 && len(res.K8sDeployments) == 0 && len(res.RabbitQueues) == 0 && len(res.Errors) == 0 {
		if res.Filter != "" {
			fmt.Printf("\nNo resources matched filter %q.\n", res.Filter)
		} else {
			fmt.Println("\nNo configured providers to discover. Run 'qxray setup' or 'qxray doctor'.")
		}
	}
	return nil
}
