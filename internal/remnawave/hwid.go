package remnawave

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"time"
)

// HWIDDevice is one device registered in the panel. The HWID is the raw
// identifier: callers store and forward only its hash.
type HWIDDevice struct {
	HWID      string
	UserID    int64
	Platform  string
	OSVersion string
	Model     string
	UserAgent string
	RequestIP string
	CreatedAt time.Time
}

// HWIDDevices reads every registered device, a thousand per page. A failing or
// missing page fails the whole call: a partial list must never be acted on.
func (c *Client) HWIDDevices(ctx context.Context) ([]HWIDDevice, error) {
	const size = 1000
	var all []HWIDDevice
	for start := 0; ; start += size {
		var page struct {
			Total   int `json:"total"`
			Devices []struct {
				HWID      string    `json:"hwid"`
				UserID    int64     `json:"userId"`
				Platform  *string   `json:"platform"`
				OSVersion *string   `json:"osVersion"`
				Model     *string   `json:"deviceModel"`
				UserAgent *string   `json:"userAgent"`
				RequestIP *string   `json:"requestIp"`
				CreatedAt time.Time `json:"createdAt"`
			} `json:"devices"`
		}
		q := url.Values{"start": {strconv.Itoa(start)}, "size": {strconv.Itoa(size)}}
		if err := c.get(ctx, "/api/hwid/devices", q, &page); err != nil {
			return nil, err
		}
		str := func(p *string) string {
			if p == nil {
				return ""
			}
			return *p
		}
		for _, d := range page.Devices {
			all = append(all, HWIDDevice{HWID: d.HWID, UserID: d.UserID, Platform: str(d.Platform), OSVersion: str(d.OSVersion),
				Model: str(d.Model), UserAgent: str(d.UserAgent), RequestIP: str(d.RequestIP), CreatedAt: d.CreatedAt})
		}
		if len(page.Devices) == 0 && start < page.Total {
			// The panel stopped short of what it counted: a partial list.
			return nil, fmt.Errorf("remnawave: the panel's list ended at %d of %d", len(all), page.Total)
		}
		if len(page.Devices) == 0 || start+len(page.Devices) >= page.Total {
			return all, nil
		}
	}
}
