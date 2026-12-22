package mcpserver

import (
	"context"

	"falar.dev/falar/internal/daemon"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type withdrawIn struct{}

// withdraw prepares the account's withdrawal. The user gives it themselves,
// in a terminal, with the name and address only they enter there.
func (t *tools) withdraw(ctx context.Context, req *mcp.CallToolRequest, _ withdrawIn) (*mcp.CallToolResult, opOut, error) {
	return t.prepare(ctx, req, daemon.OpWithdraw, daemon.OpParams{})
}
