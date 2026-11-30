package main

import (
	"errors"
	"os"

	"github.com/dakasa-yggdrasil/yggdrasil-core/repository"
	"github.com/spf13/cobra"
)

// These are privileged local DB commands. They initialize no HTTP API, SDK,
// Worker runtime or authority factory; fresh System READ cannot recurse.
func newNativePlacementCmd() *cobra.Command {
	root := &cobra.Command{Use: "native-placement", Short: "Protected Native placement installation"}
	installation := &cobra.Command{Use: "installation", Short: "Close, inspect or repin a protected installation"}
	for _, spec := range []struct{ name, operation string }{{"close", repository.NativeWorkerMemberInstallationClose}, {"read", repository.NativeWorkerMemberInstallationRead}, {"repin", repository.NativeWorkerMemberInstallationRepin}} {
		var config string
		operation := spec.operation
		command := &cobra.Command{Use: spec.name, Args: cobra.NoArgs, SilenceUsage: true, RunE: func(cmd *cobra.Command, _ []string) error {
			id := os.Getenv(repository.NativeWorkerMemberInstallationCommandIDEnvironment)
			configSHA := os.Getenv(repository.NativeWorkerMemberInstallationConfigSHAEnvironment)
			original, e := repository.NativeWorkerMemberInstallationAction(cmd.Context(), config, operation, id, configSHA)
			if e != nil {
				return errors.New("protected Native installation held")
			}
			defer original.Close()
			if original.WritePrivateJSON(cmd.OutOrStdout()) != nil {
				return errors.New("protected Native installation original unavailable")
			}
			return nil
		}}
		command.Flags().StringVar(&config, "config", "", "Protected installation configuration file")
		_ = command.MarkFlagRequired("config")
		installation.AddCommand(command)
	}
	root.AddCommand(installation)
	root.AddCommand(newNativeArtifactCredentialsCmd())
	return root
}

func init() { rootCmd.AddCommand(newNativePlacementCmd()) }
