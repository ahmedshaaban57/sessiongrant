//go:build hard

package attacks

import "golang.zx2c4.com/wireguard/wgctrl/wgtypes"

func newKey() (wgtypes.Key, error) {
	p, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return wgtypes.Key{}, err
	}
	return p.PublicKey(), nil
}
