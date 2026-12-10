// Package logicaltest is a minimal stand-in for
// github.com/hashicorp/vault/helper/testhelpers/logical. The published
// hashicorp/vault module is built against its own unreleased ./sdk, so it does
// not compile against any released vault/sdk and cannot be a test dependency.
package logicaltest

import (
	"context"

	"github.com/hashicorp/vault/sdk/logical"
)

// TestT is the subset of testing.T the runner needs; GinkgoT() satisfies it.
type TestT interface {
	Fatalf(format string, args ...interface{})
}

type TestCase struct {
	Factory logical.Factory
	Steps   []TestStep
}

type TestStep struct {
	Operation       logical.Operation
	Path            string
	Data            map[string]interface{}
	Unauthenticated bool
	ErrorOk         bool
	PreFlight       func(*logical.Request) error
	Check           func(*logical.Response) error
}

// Test runs the steps in order against one backend with in-memory storage.
func Test(t TestT, c TestCase) {
	ctx := context.Background()
	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	b, err := c.Factory(ctx, config)
	if err != nil {
		t.Fatalf("factory: %s", err)
	}

	for i, s := range c.Steps {
		req := &logical.Request{
			Operation: s.Operation,
			Path:      s.Path,
			Data:      s.Data,
			Storage:   config.StorageView,
		}
		if !s.Unauthenticated {
			req.ClientToken = "test-token"
		}
		if s.PreFlight != nil {
			if err := s.PreFlight(req); err != nil {
				t.Fatalf("step %d preflight: %s", i, err)
			}
		}

		resp, err := b.HandleRequest(ctx, req)
		if err == nil && resp != nil && resp.IsError() {
			err = resp.Error()
		}
		if err != nil && !s.ErrorOk {
			t.Fatalf("step %d %s %s: %s", i, s.Operation, s.Path, err)
		}
		if s.Check != nil {
			if err := s.Check(resp); err != nil {
				t.Fatalf("step %d %s %s check: %s", i, s.Operation, s.Path, err)
			}
		}
	}
}
