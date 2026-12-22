//go:build fivegpn_integration

package route

import (
	"github.com/metacubex/http"
)

// FixtureAuthenticatedRouterForIntegration is available only in the explicit
// integration-test build. It constructs the real controller router and real
// auth middleware, without starting a listener or changing runtime state.
// Runtime effects remain owned/injected by the API integration test fixture.
func FixtureAuthenticatedRouterForIntegration(secret string) http.Handler {
	return routerWithUI(false, secret, "", Cors{}, "")
}
