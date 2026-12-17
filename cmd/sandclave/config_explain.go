package main

import (
	"encoding/json"
	"fmt"
	"io"
	"reflect"

	"github.com/sandclave/sandclave/internal/config"
)

func configReport(diff bool) func([]string, io.Writer, io.Writer) int {
	return func(args []string, stdout, stderr io.Writer) int {
		name := "config explain"
		if diff {
			name = "config diff"
		}
		info := cmdInfo{Name: name, Summary: "Show resolved non-secret limits and agent settings as JSON."}
		fs := newCommand(info, stderr)
		path := addConfigFlag(fs)
		agent := fs.String("agent", "", "include this agent's settings")
		field := fs.String("field", "", "select one key, e.g. runtime.sessions.idle_unload or history_budget")
		var against string
		if diff {
			fs.StringVar(&against, "against", "", "other config file or directory")
		}
		if code, ok := parseArgs(fs, args, nil); !ok {
			return code
		}
		if !positionals(fs, info, 0) {
			return 2
		}
		if diff && against == "" {
			fmt.Fprintln(stderr, "config diff requires -against")
			return 2
		}
		read := func(path string) (map[string]config.Setting, error) {
			cfg, _, err := loadConfigForCLI(path, stderr)
			if err != nil {
				return nil, err
			}
			report := cfg.Runtime.EffectiveLimits()
			if *agent != "" {
				a, ok := cfg.Agents[*agent]
				if !ok {
					return nil, fmt.Errorf("unknown agent %q", *agent)
				}
				for k, v := range a.EffectiveSettings() {
					report[k] = v
				}
			}
			if *field != "" {
				v, ok := report[*field]
				if !ok {
					return nil, fmt.Errorf("unknown field %q", *field)
				}
				return map[string]config.Setting{*field: v}, nil
			}
			return report, nil
		}
		current, err := read(*path)
		if err != nil {
			fmt.Fprintln(stderr, name, err)
			return 1
		}
		var output any = current
		if diff {
			other, err := read(against)
			if err != nil {
				fmt.Fprintln(stderr, name, err)
				return 1
			}
			changes := map[string]map[string]config.Setting{}
			for k, v := range current {
				if !reflect.DeepEqual(v, other[k]) {
					changes[k] = map[string]config.Setting{"config": v, "against": other[k]}
				}
			}
			output = changes
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(output); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
}
