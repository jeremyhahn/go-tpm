// Copyright (c) 2026, Google LLC All rights reserved.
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

package tpm2

import (
	"testing"

	"github.com/google/go-tpm/internal/fips140only"
)

// skipIfFIPS140Only skips a test that cannot work when FIPS 140-only mode is
// enforced, for example because it uses SHA-1.
func skipIfFIPS140Only(t *testing.T, reason string) {
	t.Helper()
	if fips140only.Enforced() {
		t.Skipf("not available in FIPS 140-only mode: %s", reason)
	}
}
