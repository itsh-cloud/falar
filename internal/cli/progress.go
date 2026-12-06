package cli

import (
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var spinnerFrames = [...]string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

const spinnerTick = 100 * time.Millisecond

// progress shows that falar is waiting. On a styled terminal it is a
// spinner line that end erases; elsewhere its text is printed once.
type progress struct {
	c    *CLI
	mu   sync.Mutex
	text string
	// stop ends the spinner and done closes once it has; both are nil
	// without one.
	stop, done chan struct{}
}

// waiting starts showing text, a sentence without its full stop. Nothing
// else may write to standard output until end.
func (c *CLI) waiting(text string) *progress {
	p := &progress{c: c, text: text}
	if !c.spinner() {
		c.printf("%s\n", c.outStyles().dim(text+"."))
		return p
	}
	p.stop, p.done = make(chan struct{}), make(chan struct{})
	go p.spin()
	return p
}

func (p *progress) spin() {
	defer close(p.done)
	t := time.NewTicker(spinnerTick)
	defer t.Stop()
	st := p.c.outStyles()
	for i := 0; ; i++ {
		p.mu.Lock()
		text := p.text
		p.mu.Unlock()
		text = fit(text, p.c.outWidth())
		p.c.printf("\r%s %s\x1b[K", st.style(roleAsk, spinnerFrames[i%len(spinnerFrames)]), st.style(roleDim, text))
		select {
		case <-t.C:
		case <-p.stop:
			return
		}
	}
}

// set changes the text of a spinner; a printed line stays as it is.
func (p *progress) set(text string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.text = text
}

// end stops the wait and reports final as done, unless it is empty.
func (p *progress) end(final string) {
	if p.stop != nil {
		close(p.stop)
		<-p.done
		p.c.printf("\r\x1b[2K")
	}
	if final != "" {
		p.c.printf("%s\n", p.c.outStyles().ok(final))
	}
}

// spinner reports whether waits show a spinner: when standard output is a
// styled terminal.
func (c *CLI) spinner() bool {
	if c.outSpin == nil {
		f, ok := c.Out.(interface{ Fd() uintptr })
		on := ok && c.outStyles().on && isTerminal(f.Fd())
		c.outSpin = &on
	}
	return *c.outSpin
}

// outWidth is the width of standard output's terminal, 0 when unknown.
func (c *CLI) outWidth() int {
	f, ok := c.Out.(interface{ Fd() uintptr })
	if !ok {
		return 0
	}
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0
	}
	return int(ws.Col)
}

// fit cuts text so that a spinner line stays on one row of a terminal
// width columns wide: a line that wraps is redrawn on a new row.
func fit(text string, width int) string {
	r := []rune(text)
	if width <= 0 || len(r) <= width-3 {
		return text
	}
	return string(r[:max(width-4, 0)]) + "…"
}

func isTerminal(fd uintptr) bool {
	_, err := unix.IoctlGetTermios(int(fd), ioctlGetTermios)
	return err == nil
}
