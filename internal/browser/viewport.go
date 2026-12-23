package browser

import (
	"context"
	"errors"
)

// SetViewport sets the emulated page viewport without opening a debugging port.
func (p *Page) SetViewport(ctx context.Context, width, height int) error {
	if width < 100 || height < 100 || width > 10000 || height > 10000 {
		return errors.New("browser: invalid viewport dimensions")
	}
	_, err := p.b.call(ctx, p.session, "Emulation.setDeviceMetricsOverride", map[string]any{"width": width, "height": height, "deviceScaleFactor": 1, "mobile": false})
	return err
}
