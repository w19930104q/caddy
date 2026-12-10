// Copyright 2026 Matthew Holt and The Caddy Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package accesscontrol_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/accesscontrol"
)

func TestAccessControlUnmarshalCaddyfile(t *testing.T) {
	input := `access_control {
	default deny
	deny_status 403
	rule allow {
		name partner-api
		source private_ranges 203.0.113.10 198.51.100.20
		path /internal/*
		method GET POST
	}
	deny {
		path /internal/*
	}
}`

	dispenser := caddyfile.NewTestDispenser(input)
	module := new(accesscontrol.AccessControl)
	require.NoError(t, module.UnmarshalCaddyfile(dispenser))
	require.NoError(t, module.Validate())

	assert.Equal(t, "deny", module.DefaultPolicy)
	assert.Equal(t, 403, module.DenyStatusCode)
	require.Len(t, module.Rules, 2)

	assert.Equal(t, "partner-api", module.Rules[0].Name)
	assert.Equal(t, "allow", module.Rules[0].Action)
	assert.Equal(t, []string{"private_ranges", "203.0.113.10", "198.51.100.20"}, module.Rules[0].Sources)
	assert.Equal(t, []string{"/internal/*"}, module.Rules[0].Paths)
	assert.Equal(t, []string{"GET", "POST"}, module.Rules[0].Methods)

	assert.Equal(t, "deny", module.Rules[1].Action)
	assert.Equal(t, []string{"/internal/*"}, module.Rules[1].Paths)
}

func TestAccessControlUnmarshalCaddyfileRejectsUnknownSubdirective(t *testing.T) {
	input := `access_control {
	bogus value
}`
	module := new(accesscontrol.AccessControl)
	err := module.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unrecognized access_control subdirective")
}
