package types

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"math/bits"
)

// ViewID is an immutable nonnegative integer. Its private magnitude is a
// minimal big-endian byte string; the empty string denotes zero. Copies are
// independent values and canonical representations are valid map keys.
type ViewID struct {
	magnitude string
}

func ViewIDFromUint64(value uint64) ViewID {
	if value == 0 {
		return ViewID{}
	}
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], value)
	first := 0
	for raw[first] == 0 {
		first++
	}
	return ViewID{magnitude: string(raw[first:])}
}

// ViewIDFromCanonicalBytes accepts one zero byte for zero and a nonempty,
// minimal magnitude for positive integers. It takes ownership by copying.
func ViewIDFromCanonicalBytes(raw []byte) (ViewID, error) {
	if len(raw) == 0 || (len(raw) > 1 && raw[0] == 0) {
		return ViewID{}, errors.New("view magnitude is not canonical")
	}
	if len(raw) == 1 && raw[0] == 0 {
		return ViewID{}, nil
	}
	return ViewID{magnitude: string(raw)}, nil
}

func (view ViewID) Succ() ViewID {
	if view.IsZero() {
		return ViewIDFromUint64(1)
	}
	raw := []byte(view.magnitude)
	for index := len(raw) - 1; index >= 0; index-- {
		if raw[index] < 255 {
			raw[index]++
			return ViewID{magnitude: string(raw)}
		}
		raw[index] = 0
	}
	return ViewID{magnitude: string(append([]byte{1}, raw...))}
}

func (view ViewID) Cmp(other ViewID) int {
	if len(view.magnitude) < len(other.magnitude) {
		return -1
	}
	if len(view.magnitude) > len(other.magnitude) {
		return 1
	}
	if view.magnitude < other.magnitude {
		return -1
	}
	if view.magnitude > other.magnitude {
		return 1
	}
	return 0
}

func (view ViewID) Equal(other ViewID) bool { return view == other }

func (view ViewID) IsZero() bool { return view.magnitude == "" }

func (view ViewID) CanonicalBytes() []byte {
	if view.IsZero() {
		return []byte{0}
	}
	return []byte(view.magnitude)
}

// Uint64 is a checked compatibility conversion, not the view's authority.
func (view ViewID) Uint64() (uint64, error) {
	if len(view.magnitude) > 8 {
		return 0, errors.New("view does not fit uint64")
	}
	var value uint64
	for index := 0; index < len(view.magnitude); index++ {
		value = value<<8 | uint64(view.magnitude[index])
	}
	return value, nil
}

// ModUint64 reduces the full magnitude, including every extended byte.
func (view ViewID) ModUint64(divisor uint64) (uint64, error) {
	if divisor == 0 {
		return 0, errors.New("view divisor is zero")
	}
	var remainder uint64
	for index := 0; index < len(view.magnitude); index++ {
		high := remainder >> 56
		low := remainder<<8 | uint64(view.magnitude[index])
		_, remainder = bits.Div64(high, low, divisor)
	}
	return remainder, nil
}

func (view ViewID) String() string {
	return new(big.Int).SetBytes([]byte(view.magnitude)).String()
}

func (view ViewID) Format(state fmt.State, verb rune) {
	switch verb {
	case 'd', 's', 'v':
		_, _ = state.Write([]byte(view.String()))
	case 'x', 'X':
		value := new(big.Int).SetBytes([]byte(view.magnitude))
		if verb == 'X' {
			_, _ = fmt.Fprintf(state, "%X", value)
		} else {
			_, _ = state.Write([]byte(value.Text(16)))
		}
	default:
		_, _ = fmt.Fprintf(state, "%%!%c(ViewID=%s)", verb, view.String())
	}
}

// MarshalJSON emits an exact integer token. Every legacy uint64 value has
// the same JSON representation as before; larger values never use floats.
func (view ViewID) MarshalJSON() ([]byte, error) {
	return []byte(view.String()), nil
}

func parseViewIDDecimal(raw []byte) (ViewID, error) {
	if len(raw) == 0 || (len(raw) > 1 && raw[0] == '0') {
		return ViewID{}, errors.New("view integer is not canonical")
	}
	for _, digit := range raw {
		if digit < '0' || digit > '9' {
			return ViewID{}, errors.New("view must be a nonnegative integer")
		}
	}
	value, ok := new(big.Int).SetString(string(raw), 10)
	if !ok {
		return ViewID{}, errors.New("invalid view integer")
	}
	return ViewID{magnitude: string(value.Bytes())}, nil
}

func (view *ViewID) UnmarshalJSON(raw []byte) error {
	if view == nil {
		return errors.New("nil view receiver")
	}
	raw = bytes.TrimSpace(raw)
	if bytes.Equal(raw, []byte("null")) {
		// encoding/json also leaves legacy integer destinations unchanged.
		return nil
	}
	decoded, err := parseViewIDDecimal(raw)
	if err != nil {
		return err
	}
	*view = decoded
	return nil
}

func (view ViewID) MarshalText() ([]byte, error) {
	return []byte(view.String()), nil
}

func (view *ViewID) UnmarshalText(raw []byte) error {
	if view == nil {
		return errors.New("nil view receiver")
	}
	decoded, err := parseViewIDDecimal(raw)
	if err != nil {
		return err
	}
	*view = decoded
	return nil
}

func (view ViewID) GobEncode() ([]byte, error) {
	return view.CanonicalBytes(), nil
}

func (view *ViewID) GobDecode(raw []byte) error {
	if view == nil {
		return errors.New("nil view receiver")
	}
	decoded, err := ViewIDFromCanonicalBytes(raw)
	if err != nil {
		return err
	}
	*view = decoded
	return nil
}

// AddUint64 returns view + delta as a new ViewID without overflow.
func (view ViewID) AddUint64(delta uint64) ViewID {
	if delta == 0 {
		return view
	}
	bi := new(big.Int).SetBytes([]byte(view.magnitude))
	bi.Add(bi, new(big.Int).SetUint64(delta))
	return ViewID{magnitude: string(bi.Bytes())}
}

// SubUint64 returns view - delta, or an error if delta > view (underflow).
func (view ViewID) SubUint64(delta uint64) (ViewID, error) {
	if delta == 0 {
		return view, nil
	}
	bi := new(big.Int).SetBytes([]byte(view.magnitude))
	d := new(big.Int).SetUint64(delta)
	if bi.Cmp(d) < 0 {
		return ViewID{}, errors.New("view subtraction underflow")
	}
	bi.Sub(bi, d)
	return ViewID{magnitude: string(bi.Bytes())}, nil
}

// ToViewID safely converts any supported integer, string, or ViewID representation into ViewID.
func ToViewID(v any) (ViewID, bool) {
	switch val := v.(type) {
	case ViewID:
		return val, true
	case *ViewID:
		if val == nil {
			return ViewID{}, false
		}
		return *val, true
	case uint64:
		return ViewIDFromUint64(val), true
	case int:
		if val < 0 {
			return ViewID{}, false
		}
		return ViewIDFromUint64(uint64(val)), true
	case int64:
		if val < 0 {
			return ViewID{}, false
		}
		return ViewIDFromUint64(uint64(val)), true
	case uint:
		return ViewIDFromUint64(uint64(val)), true
	case uint32:
		return ViewIDFromUint64(uint64(val)), true
	case uint16:
		return ViewIDFromUint64(uint64(val)), true
	case uint8:
		return ViewIDFromUint64(uint64(val)), true
	case int32:
		if val < 0 {
			return ViewID{}, false
		}
		return ViewIDFromUint64(uint64(val)), true
	case int16:
		if val < 0 {
			return ViewID{}, false
		}
		return ViewIDFromUint64(uint64(val)), true
	case int8:
		if val < 0 {
			return ViewID{}, false
		}
		return ViewIDFromUint64(uint64(val)), true
	case string:
		var vid ViewID
		if err := vid.UnmarshalText([]byte(val)); err == nil {
			return vid, true
		}
		return ViewID{}, false
	default:
		return ViewID{}, false
	}
}
