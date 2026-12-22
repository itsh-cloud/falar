package mcpserver

import (
	"context"

	"falar.dev/falar/internal/daemon"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const toolWithdraw = "falar_withdraw"

type withdrawIn struct{}

// withdraw prepares the account's withdrawal. The user gives it themselves
// in a terminal, with the name and address only they enter.
func (t *tools) withdraw(ctx context.Context, req *mcp.CallToolRequest, _ withdrawIn) (*mcp.CallToolResult, opOut, error) {
	return t.prepareOrResume(ctx, req, toolWithdraw, daemon.OpWithdraw, daemon.OpParams{})
}
