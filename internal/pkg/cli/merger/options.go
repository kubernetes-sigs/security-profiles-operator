/*
Copyright The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package merger

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	ucli "github.com/urfave/cli/v2"

	"sigs.k8s.io/security-profiles-operator/internal/pkg/cli"
)

// Options define all possible options for the merger.
type Options struct {
	inputFiles []string
	outputFile string
	// outputFileSet is set if the output file got passed.
	outputFileSet bool
	check         bool
}

// Default returns a default options instance.
func Default() *Options {
	return &Options{
		outputFile: DefaultOutputFile,
	}
}

// Flags returns the flags of the merge command.
func Flags() []ucli.Flag {
	return []ucli.Flag{
		&ucli.StringFlag{
			Name:        FlagOutputFile,
			Aliases:     []string{"o"},
			Usage:       "the output file path for the combined profile",
			DefaultText: DefaultOutputFile,
			TakesFile:   true,
		},
		&ucli.BoolFlag{
			Name:    FlagCheck,
			Aliases: []string{"c"},
			Usage: "do not write an output file, " +
				"but exit with an error if the rules of the first profile are not a superset " +
				"of the rules of all others",
		},
	}
}

// FromContext can be used to create Options from an CLI context.
func FromContext(ctx *ucli.Context) (*Options, error) {
	options := Default()

	args := ctx.Args().Slice()
	if len(args) == 0 {
		return nil, errors.New("no profiles provided")
	}

	// A flag after the profiles is not parsed, but taken for a profile which
	// does not exist.
	for _, arg := range args {
		if !cli.LooksLikeFlag(arg) {
			continue
		}

		if _, err := os.Stat(arg); errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("profile %s does not exist: %s", arg, cli.FlagOrderHint)
		} else if err != nil {
			return nil, fmt.Errorf("profile %s: %w", arg, err)
		}
	}

	options.inputFiles = args

	options.check = ctx.Bool(FlagCheck)

	if ctx.IsSet(FlagOutputFile) {
		options.outputFile = ctx.String(FlagOutputFile)
		options.outputFileSet = true
	}

	if options.outputFile == "" {
		return nil, errors.New("no filename provided")
	}

	return options, nil
}
