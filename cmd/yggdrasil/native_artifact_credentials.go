package main

import (
	"encoding/json"
	"errors"
	"os"

	"github.com/dakasa-yggdrasil/yggdrasil-core/addons"
	"github.com/spf13/cobra"
)

func newNativeArtifactCredentialsCmd() *cobra.Command {
	root := &cobra.Command{Use: "artifact-credentials", Short: "Protected owner initialization of Native artifact credentials"}
	var config string
	initialize := &cobra.Command{Use: "initialize", Args: cobra.NoArgs, SilenceUsage: true, RunE: func(cmd *cobra.Command, _ []string) error {
		receipt, e := addons.InitializeNativeArtifactCredentials(cmd.Context(), config, os.Getenv(addons.NativeArtifactInitializationConfigSHAEnvironment))
		if e != nil {
			return errors.New("protected Native artifact initialization held")
		}
		if json.NewEncoder(cmd.OutOrStdout()).Encode(receipt) != nil {
			return errors.New("protected Native artifact initialization receipt unavailable")
		}
		return nil
	}}
	initialize.Flags().StringVar(&config, "config", "", "Protected owner configuration file")
	_ = initialize.MarkFlagRequired("config")
	root.AddCommand(initialize)
	return root
}
