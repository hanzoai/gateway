package cmd

import (
	"os"

	"github.com/spf13/cobra"
)

// resolveConfigFile returns the explicit -c/--config path if set, otherwise
// GATEWAY_CONFIG, otherwise the first existing default config file so a fresh
// checkout can run `./gateway run` or `./gateway check` with zero flags.
func resolveConfigFile() string {
	if cfgFile != "" {
		return cfgFile
	}
	if v := os.Getenv("GATEWAY_CONFIG"); v != "" {
		return v
	}
	for _, candidate := range []string{
		"gateway.json",
		"configs/example/gateway.json",
		"/etc/gateway/gateway.json",
	} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

func runFunc(cmd *cobra.Command, _ []string) {
	cfgFile = resolveConfigFile()
	if cfgFile == "" {
		cmd.Println("Please, provide the path to the configuration file with --config or see all the options with --help")
		return
	}
	serviceConfig, err := parser.Parse(cfgFile)
	if err != nil {
		cmd.Printf("ERROR parsing the configuration file: %s\n", err.Error())
		os.Exit(-1)
	}
	serviceConfig.Debug = serviceConfig.Debug || (debug > 0)
	if port != 0 {
		serviceConfig.Port = port
	}
	run(serviceConfig)
}
