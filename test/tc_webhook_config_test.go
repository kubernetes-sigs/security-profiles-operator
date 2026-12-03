//go:build e2e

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

package e2e_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"
)

const (
	whNamespaceSelector = `{"matchExpressions":[{"key":"prod","operator":"In","values":["true"]}]}`
	// The binding webhook always excludes the operator namespace, also from a
	// user provided selector.
	whBindingNamespaceSelector = `{"matchExpressions":[` +
		`{"key":"prod","operator":"In","values":["true"]},` +
		`{"key":"kubernetes.io/metadata.name","operator":"NotIn","values":["security-profiles-operator"]}]}`
	whObjectSelector = `{"matchExpressions":[{"key":"record-pod","operator":"In","values":["true"]}]}`
)

type whConfigOutput struct {
	name              string
	namespaceSelector string
	objectSelector    string
	failurePolicy     string
}

const (
	bindingIdx = iota
	recordingIdx
	numWebhooks
)

func (e *e2e) testCaseWebhookOptionsChange([]string) {
	if !e.testWebhookConfig {
		e.T().Skip("Skipping webhook config related tests")
	}

	e.logf("Change webhook options")

	whDefault := e.getAllWebhookAttributes()
	e.checkWatchedNamespacesRestriction(whDefault)

	//nolint:lll // very long patch line
	whPatch := fmt.Sprintf(
		`{"spec":{"webhook":{"options":[{"name":"binding.spo.io","failurePolicy":"Ignore","namespaceSelector":%s, "objectSelector":%s}]}}}`,
		whNamespaceSelector,
		whObjectSelector,
	)
	e.logf("Using patch: %s", whPatch)
	e.kubectlOperatorNS("patch", "spod", "spod", "-p", whPatch, "--type=merge")

	// The operator keeps restricting the binding webhook to the watched
	// namespaces, like the default selector.
	bindingNamespaceSelector := e.withWatchedNamespaces(
		whBindingNamespaceSelector, whDefault[bindingIdx].namespaceSelector,
	)

	// check the configured hook
	whPatchedConfig := e.waitForWebhookAttributes(func(config []*whConfigOutput) bool {
		return config[bindingIdx].failurePolicy == "Ignore" &&
			jsonEqual(bindingNamespaceSelector, config[bindingIdx].namespaceSelector) &&
			jsonEqual(whObjectSelector, config[bindingIdx].objectSelector)
	})
	e.Equal("Ignore", whPatchedConfig[bindingIdx].failurePolicy)
	e.JSONEq(bindingNamespaceSelector, whPatchedConfig[bindingIdx].namespaceSelector)
	e.JSONEq(whObjectSelector, whPatchedConfig[bindingIdx].objectSelector)
	// check the other hook did not change
	e.Equal("Fail", whPatchedConfig[recordingIdx].failurePolicy)
	e.Equal(
		whDefault[recordingIdx].namespaceSelector,
		whPatchedConfig[recordingIdx].namespaceSelector,
	)
	e.Equal(
		whDefault[recordingIdx].objectSelector,
		whPatchedConfig[recordingIdx].objectSelector,
	)

	// go back to defaults
	e.kubectlOperatorNS(
		"patch",
		"spod",
		"spod",
		"-p",
		`{"spec":{"webhook":{"options":[]}}}`,
		"--type=merge",
	)

	// check we are back to defaults
	whRevertedConfig := e.waitForWebhookAttributes(func(config []*whConfigOutput) bool {
		return config[bindingIdx].failurePolicy == whDefault[bindingIdx].failurePolicy &&
			config[bindingIdx].namespaceSelector == whDefault[bindingIdx].namespaceSelector &&
			config[bindingIdx].objectSelector == whDefault[bindingIdx].objectSelector
	})
	e.Equal("Fail", whRevertedConfig[bindingIdx].failurePolicy)
	e.Equal(whDefault[bindingIdx].namespaceSelector, whRevertedConfig[bindingIdx].namespaceSelector)
	e.Equal(whDefault[bindingIdx].objectSelector, whRevertedConfig[bindingIdx].objectSelector)
	// check the other hook did not change
	e.Equal("Fail", whRevertedConfig[recordingIdx].failurePolicy)
	e.Equal(
		whDefault[recordingIdx].namespaceSelector,
		whRevertedConfig[recordingIdx].namespaceSelector,
	)
	e.Equal(
		whDefault[recordingIdx].objectSelector,
		whRevertedConfig[recordingIdx].objectSelector,
	)
}

// waitForWebhookAttributes waits until the webhook attributes are the expected
// ones and returns them. The operator does not apply all attributes of a
// change of the webhook options at once, so every checked attribute has to be
// waited for. The caller asserts the returned attributes, which fails with the
// last state if they never got there.
func (e *e2e) waitForWebhookAttributes(done func([]*whConfigOutput) bool) []*whConfigOutput {
	var config []*whConfigOutput

	err := poll(4*defaultWaitTime, time.Second, func() error {
		config = e.getAllWebhookAttributes()
		if !done(config) {
			return errors.New("the webhook attributes did not change yet")
		}

		return nil
	})
	if err != nil {
		e.logf("%v", err)
	}

	return config
}

// labelSelectorJSON is the part of a label selector which the webhook tests
// compare.
type labelSelectorJSON struct {
	MatchLabels      map[string]string `json:"matchLabels,omitempty"`
	MatchExpressions []map[string]any  `json:"matchExpressions,omitempty"`
}

// withWatchedNamespaces returns the expected selector with the restriction to
// the watched namespaces appended, which the operator adds to the deployed
// default selector if it is restricted to namespaces, like with the
// namespace-operator.yaml manifest.
func (e *e2e) withWatchedNamespaces(expected, deployedDefault string) string {
	var deployed, selector labelSelectorJSON

	e.Require().NoError(json.Unmarshal([]byte(deployedDefault), &deployed))
	e.Require().NoError(json.Unmarshal([]byte(expected), &selector))

	for _, expr := range deployed.MatchExpressions {
		if expr["key"] == "kubernetes.io/metadata.name" && expr["operator"] == "In" {
			selector.MatchExpressions = append(selector.MatchExpressions, expr)
		}
	}

	out, err := json.Marshal(selector)
	e.Require().NoError(err)

	return string(out)
}

// checkWatchedNamespacesRestriction asserts that the binding and recording
// webhooks are restricted to the watched namespaces, if the deployed operator
// is restricted to namespaces, like with the namespace-operator.yaml
// manifest.
func (e *e2e) checkWatchedNamespacesRestriction(config []*whConfigOutput) {
	restricted := e.kubectlOperatorNS(
		"get",
		"deployment",
		"security-profiles-operator",
		"--output",
		`jsonpath={.spec.template.spec.containers[0].env[?(@.name=="RESTRICT_TO_NAMESPACE")].value}`,
	)
	if restricted == "" {
		return
	}

	for _, idx := range []int{bindingIdx, recordingIdx} {
		var selector labelSelectorJSON

		e.Require().NoError(json.Unmarshal([]byte(config[idx].namespaceSelector), &selector))
		e.True(slices.ContainsFunc(selector.MatchExpressions, func(expr map[string]any) bool {
			return expr["key"] == "kubernetes.io/metadata.name" && expr["operator"] == "In"
		}), "%s is not restricted to the watched namespaces: %s",
			config[idx].name, config[idx].namespaceSelector)
	}
}

// jsonEqual reports whether both strings are the same JSON document.
func jsonEqual(expected, actual string) bool {
	var expectedValue, actualValue any
	if json.Unmarshal([]byte(expected), &expectedValue) != nil ||
		json.Unmarshal([]byte(actual), &actualValue) != nil {
		return false
	}

	return reflect.DeepEqual(expectedValue, actualValue)
}

func getWhConfigs() []*whConfigOutput {
	whConfigs := make([]*whConfigOutput, numWebhooks)
	whConfigs[0] = &whConfigOutput{name: "binding.spo.io"}
	whConfigs[1] = &whConfigOutput{name: "recording.spo.io"}

	return whConfigs
}

func (e *e2e) getAllWebhookAttributes() []*whConfigOutput {
	out := getWhConfigs()
	for i := range out {
		out[i].objectSelector = e.getWebhookAttribute(out[i].name, "objectSelector")
		out[i].namespaceSelector = e.getWebhookAttribute(out[i].name, "namespaceSelector")
		out[i].failurePolicy = e.getWebhookAttribute(out[i].name, "failurePolicy")
	}

	return out
}

func (e *e2e) getWebhookAttribute(hook, attr string) string {
	jsonPath := fmt.Sprintf("{.webhooks[?(@.name==%q)].%s}", hook, attr)

	return e.kubectlOperatorNS("get", "MutatingWebhookConfiguration",
		"spo-mutating-webhook-configuration",
		"--output", "jsonpath="+jsonPath)
}

func (e *e2e) testCaseWebhookHTTP([]string) {
	if !e.testWebhookHTTP {
		e.T().Skip("Skipping webhook HTTP version related tests")
	}

	e.logf("Test webhook HTTP version")

	endpoints := []string{
		curlHTTPVerCMD + webhooksURL + "mutate-v1-pod-binding",
		curlHTTPVerCMD + webhooksURL + "mutate-v1-pod-recording",
	}
	for _, endpoint := range endpoints {
		output := e.runAndRetryPodCMD(endpoint)
		e.assertHTTP11(output)
	}
}
