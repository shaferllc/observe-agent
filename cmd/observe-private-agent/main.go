// observe-private-agent runs Observe (observe.live) monitors from inside your network: it polls Observe over
// outbound HTTPS for the checks assigned to it, runs them locally and posts signed results, buffering while Observe
// is unreachable. It never listens on a port.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/shaferllc/observe-agent/internal/privateagent"
)

var version = "dev" // set by GoReleaser

func main() {
	os.Exit(run())
}

func run() int {
	showVersion := flag.Bool("version", false, "print the version and exit")
	once := flag.String("once", "", "run the check for this monitor id now, print the result as JSON and exit (nothing is posted)")
	checkConfig := flag.Bool("check-config", false, "validate the configuration, state directory and connection to Observe, then exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return 0
	}

	logger := log.New(os.Stderr, "", log.LstdFlags)
	cfg, problems := privateagent.LoadConfig(os.Getenv)
	if len(problems) > 0 && !*checkConfig {
		for _, p := range problems {
			logger.Print(p)
		}
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *checkConfig {
		for _, p := range problems {
			fmt.Printf("FAIL %v\n", p)
		}
		api, err := privateagent.NewAPIClient(cfg)
		if err != nil {
			fmt.Printf("FAIL %v\n", err)
			return 1
		}
		if err := privateagent.CheckConfig(ctx, cfg, api, os.Stdout); err != nil || len(problems) > 0 {
			return 1
		}
		return 0
	}

	agent, err := privateagent.New(cfg, version, logger)
	if err != nil {
		logger.Print(err)
		return 2
	}

	if *once != "" {
		if err := agent.Once(ctx, *once, os.Stdout); err != nil {
			logger.Print(err)
			return 1
		}
		return 0
	}

	logger.Printf("observe-private-agent %s starting: %s", version, cfg.Redacted())
	if err := agent.Run(ctx); err != nil {
		logger.Print(err)
		if errors.Is(err, privateagent.ErrRevoked) {
			return 3
		}
		return 1
	}
	return 0
}
