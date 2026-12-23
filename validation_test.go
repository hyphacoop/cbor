package cbor

import (
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type hexMarshaler string

func (m hexMarshaler) MarshalCBOR() ([]byte, error) {
	return mustHexDecode(string(m)), nil
}

// decodeUndecoded decodes the data in ways that don't parse it into Go values.
func decodeUndecoded(dm DecMode, data []byte) map[string]error {
	var raw RawMessage
	var unknownField struct{ Other int }
	return map[string]error{
		"RawMessage":    dm.Unmarshal(data, &raw),
		"unknown field": dm.Unmarshal(append(mustHexDecode("a16161"), data...), &unknownField),
		"Wellformed":    dm.Wellformed(data),
	}
}

func TestEnforceUTF8Decode(t *testing.T) {
	strict, err := DecOptions{EnforceUTF8: true}.DecMode()
	if err != nil {
		t.Fatal(err)
	}
	lax, err := DecOptions{}.DecMode()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		src    string
		reject bool
	}{
		{name: "string", src: "61ff", reject: true},
		{name: "map key", src: "a161ff00", reject: true},
		{name: "in array", src: "8161ff", reject: true},
		{name: "indefinite length", src: "7f61ffff", reject: true},
		{name: "valid", src: "62c3bc", reject: false},
		{name: "byte string", src: "41ff", reject: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := mustHexDecode(tc.src)
			for name, err := range decodeUndecoded(strict, data) {
				var semanticError *SemanticError
				if tc.reject != errors.As(err, &semanticError) || (err != nil) != tc.reject {
					t.Errorf("%s: got error %v, want rejected = %v", name, err, tc.reject)
				}
			}
			// Without the option, this data isn't checked
			for name, err := range decodeUndecoded(lax, data) {
				if err != nil {
					t.Errorf("%s: got error %v without EnforceUTF8", name, err)
				}
			}
		})
	}
}

func TestEnforceUTF8Encode(t *testing.T) {
	strict, err := EncOptions{EnforceUTF8: true, TextMarshaler: TextMarshalerTextString}.EncMode()
	if err != nil {
		t.Fatal(err)
	}
	asBytes, err := EncOptions{
		EnforceUTF8: true, String: StringToByteString, FieldName: FieldNameToByteString,
	}.EncMode()
	if err != nil {
		t.Fatal(err)
	}
	type unknown struct {
		Unknown map[string]any `cbor:",unknown"`
	}
	for _, tc := range []struct {
		name       string
		v          any
		onlyAsText bool // Valid if strings are encoded to CBOR byte strings
	}{
		{name: "string", v: "\xff", onlyAsText: true},
		{name: "map key", v: map[string]int{"\xff": 1}, onlyAsText: true},
		{name: "field name", v: struct {
			A int `cbor:"\xff"`
		}{}, onlyAsText: true},
		{name: "unknown field name", v: unknown{map[string]any{"\xff": 1}}, onlyAsText: true},
		{name: "Marshaler", v: hexMarshaler("61ff")},
		{name: "RawMessage", v: RawMessage(mustHexDecode("61ff"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if b, err := strict.Marshal(tc.v); err == nil {
				t.Errorf("Marshal(%#v) = 0x%x, want error", tc.v, b)
			}
			if _, err := asBytes.Marshal(tc.v); (err == nil) != tc.onlyAsText {
				t.Errorf("Marshal(%#v) to byte strings returned error %v", tc.v, err)
			}
			if _, err := Marshal(tc.v); err != nil {
				t.Errorf("Marshal(%#v) without EnforceUTF8 returned error %v", tc.v, err)
			}
		})
	}
}

func TestEnforceSortDupMapKey(t *testing.T) {
	enforced, err := DecOptions{EnforceSort: true, DupMapKey: DupMapKeyEnforcedAPF}.DecMode()
	if err != nil {
		t.Fatal(err)
	}
	quiet, err := DecOptions{EnforceSort: true}.DecMode()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		src  string
		want error
	}{
		{src: "a2616100616100", want: &DupMapKeyError{"a", 1}},
		{src: "a3616100616200616200", want: &DupMapKeyError{"b", 2}},
		{src: "a201000100", want: &DupMapKeyError{uint64(1), 1}},
		{src: "81a2616100616100", want: &DupMapKeyError{"a", 1}},
		{src: "a2616100616200"},
		{src: "a16161a1616100"},
	} {
		data := mustHexDecode(tc.src)
		for name, err := range decodeUndecoded(enforced, data) {
			if tc.want == nil && err != nil || tc.want != nil && !reflect.DeepEqual(err, tc.want) {
				t.Errorf("%s: 0x%s returned error %v, want %v", name, tc.src, err, tc.want)
			}
		}
		for name, err := range decodeUndecoded(quiet, data) {
			if err != nil {
				t.Errorf("%s: 0x%s returned error %v with DupMapKeyQuiet", name, tc.src, err)
			}
		}
	}
}

type binaryMarshalerKey string

func (k binaryMarshalerKey) MarshalBinary() ([]byte, error) { return []byte(k), nil }

type constantKey string

func (constantKey) MarshalCBOR() ([]byte, error) { return mustHexDecode("6161"), nil }

func TestMapKeyStringOnlyEncodedType(t *testing.T) {
	for _, sort := range []SortMode{SortNone, SortBytewiseLexical} {
		em, err := EncOptions{MapKeyStringOnly: true, Sort: sort}.EncMode()
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []any{
			map[ByteString]int{"a": 1, "b": 1},
			map[binaryMarshalerKey]int{"a": 1, "b": 1},
			map[hexMarshaler]int{"01": 1, "02": 1},
		} {
			if b, err := em.Marshal(v); err == nil {
				t.Errorf("Marshal(%#v) = 0x%x, want error", v, b)
			}
		}
		for _, v := range []any{
			map[string]int{"a": 1, "b": 1},
			map[hexMarshaler]int{"6161": 1, "6162": 1},
		} {
			if _, err := em.Marshal(v); err != nil {
				t.Errorf("Marshal(%#v) returned error %v", v, err)
			}
		}
	}
}

func TestDuplicateKeyEncode(t *testing.T) {
	em, err := EncOptions{MapKeyStringOnly: true, Sort: SortBytewiseLexical}.EncMode()
	if err != nil {
		t.Fatal(err)
	}
	type s struct {
		A       int            `cbor:"a,omitempty"`
		Unknown map[string]any `cbor:",unknown"`
	}
	for _, v := range []any{
		s{A: 1, Unknown: map[string]any{"a": 1}},
		map[constantKey]int{"x": 1, "y": 1},
	} {
		if b, err := em.Marshal(v); err == nil {
			t.Errorf("Marshal(%#v) = 0x%x, want error", v, b)
		}
	}
	// The field is omitted, so there's no duplicate
	b, err := em.Marshal(s{Unknown: map[string]any{"a": 1}})
	if want := mustHexDecode("a1616101"); err != nil || !reflect.DeepEqual(b, want) {
		t.Errorf("got 0x%x, %v, want 0x%x", b, err, want)
	}
}

func TestTagValidate(t *testing.T) {
	type tagged []byte
	errInvalid := errors.New("invalid content")
	tags := NewTagSet()
	err := tags.Add(TagOptions{
		DecTag: DecTagRequired,
		EncTag: EncTagRequired,
		Validate: func(content []byte) error {
			if !reflect.DeepEqual(content, mustHexDecode("4101")) {
				return errInvalid
			}
			return nil
		},
	}, reflect.TypeOf(tagged{}), 42)
	if err != nil {
		t.Fatal(err)
	}
	for _, tagsMd := range []TagsMode{TagsAllowed, TagsLimited} {
		dm, err := DecOptions{TagsMd: tagsMd}.DecModeWithTags(tags)
		if err != nil {
			t.Fatal(err)
		}
		em, err := EncOptions{TagsMd: tagsMd}.EncModeWithTags(tags)
		if err != nil {
			t.Fatal(err)
		}

		for src, want := range map[string]error{
			"d82a4101":   nil,
			"d82a4102":   errInvalid,
			"81d82a4102": errInvalid,
			"d82a6101":   errInvalid,
		} {
			data := mustHexDecode(src)
			for name, err := range decodeUndecoded(dm, data) {
				if !errors.Is(err, want) {
					t.Errorf("%s: 0x%s returned error %v, want %v", name, src, err, want)
				}
			}
			if _, err := em.Marshal(RawMessage(data)); (err == nil) != (want == nil) {
				t.Errorf("Marshal(RawMessage(0x%s)) returned error %v, want %v", src, err, want)
			}
		}

		if _, err := em.Marshal(Tag{42, []byte{1}}); err != nil {
			t.Errorf("Marshal(Tag) returned error %v", err)
		}
		if _, err := em.Marshal([]any{Tag{42, []byte{2}}}); !errors.Is(err, errInvalid) {
			t.Errorf("Marshal(Tag) returned error %v, want %v", err, errInvalid)
		}
	}
}

// TestMarshalerConcurrent is only useful with the race detector enabled.
func TestMarshalerConcurrent(t *testing.T) {
	tags := NewTagSet()
	type tagged []byte
	err := tags.Add(TagOptions{EncTag: EncTagRequired}, reflect.TypeOf(tagged{}), 42)
	if err != nil {
		t.Fatal(err)
	}
	opts := EncOptions{TagsMd: TagsLimited}
	em, err := opts.EncMode()
	if err != nil {
		t.Fatal(err)
	}
	emTags, err := opts.EncModeWithTags(tags)
	if err != nil {
		t.Fatal(err)
	}
	emShared, err := opts.EncModeWithSharedTags(tags)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, mode := range []EncMode{em, emTags, emShared} {
				if _, err := mode.Marshal(hexMarshaler("6161")); err != nil {
					t.Error(err)
				}
			}
			// The mode must know about the tags
			for _, mode := range []EncMode{emTags, emShared} {
				if _, err := mode.Marshal(hexMarshaler("d82a4101")); err != nil {
					t.Error(err)
				}
			}
			if _, err := em.Marshal(hexMarshaler("d82a4101")); err == nil {
				t.Error("tag without a TagSet: want error")
			}
		}()
	}
	wg.Wait()
}

// upperKey makes different CBOR keys become the same Go key.
type upperKey string

func (k *upperKey) UnmarshalCBOR(data []byte) error {
	var s string
	if err := Unmarshal(data, &s); err != nil {
		return err
	}
	*k = upperKey(strings.ToUpper(s))
	return nil
}

// TestDupMapKeyPrechecked tests that duplicate keys are found when decoding, both with options
// that let wellformed find all of them, and with options that don't.
func TestDupMapKeyPrechecked(t *testing.T) {
	type fields struct {
		A       int `cbor:"a"`
		Ignored int `cbor:"-"`
	}
	type unknown struct {
		A       int            `cbor:"a"`
		Unknown map[string]any `cbor:",unknown"`
	}
	types := []any{map[string]int{}, map[any]any{}, map[string]any{}, fields{}, unknown{}}

	full := DecOptions{
		DupMapKey:         DupMapKeyEnforcedAPF,
		DefaultMapType:    reflect.TypeOf(map[string]any{}),
		IndefLength:       IndefLengthForbidden,
		EnforceIntPrefEnc: true,
		MapKeyTypeStrict:  true,
		EnforceSort:       true,
	}
	longLengths := full
	longLengths.EnforceIntPrefEnc = false
	indefLength := full
	indefLength.IndefLength = IndefLengthAllowed
	unsorted := full
	unsorted.EnforceSort = false

	for _, tc := range []struct {
		name       string
		opts       DecOptions
		prechecked bool
		data       string
		wantErr    bool
	}{
		{"all options", full, true, "a2616201616202", true},
		{"all options, no duplicate", full, true, "a2616201616302", false},
		// The same key, but with an unneeded length byte the second time
		{"long lengths", longLengths, false, "a261620178016202", true},
		{"indefinite length map", indefLength, false, "bf616201616202ff", true},
		{"unsorted", unsorted, false, "a3616201616301616202", true},
	} {
		dm, err := tc.opts.DecMode()
		if err != nil {
			t.Fatal(err)
		}
		if got := dm.(*decMode).dupTextKeysPrechecked; got != tc.prechecked {
			t.Errorf("%s: dupTextKeysPrechecked is %v, want %v", tc.name, got, tc.prechecked)
		}
		for _, typ := range types {
			v := reflect.New(reflect.TypeOf(typ))
			err := dm.Unmarshal(mustHex(tc.data), v.Interface())
			var dupErr *DupMapKeyError
			if tc.wantErr && !errors.As(err, &dupErr) {
				t.Errorf("%s: %T: got error %v, want DupMapKeyError", tc.name, typ, err)
			} else if !tc.wantErr && err != nil {
				t.Errorf("%s: %T: %v", tc.name, typ, err)
			}
		}
	}

	dm, err := full.DecMode()
	if err != nil {
		t.Fatal(err)
	}
	var dupErr *DupMapKeyError
	different := mustHex("a2614101616102") // {"A": 1, "a": 2}
	var custom map[upperKey]int
	if err := dm.Unmarshal(different, &custom); !errors.As(err, &dupErr) {
		t.Errorf("custom key type: got error %v, want DupMapKeyError", err)
	}
	var s struct{ A int }
	if err := dm.Unmarshal(different, &s); !errors.As(err, &dupErr) {
		t.Errorf("keys matching the same field: got error %v, want DupMapKeyError", err)
	}
	// Keys already in the Go map aren't duplicates
	existing := map[string]int{"A": 5, "b": 6}
	if err := dm.Unmarshal(different, &existing); err != nil {
		t.Error(err)
	} else if want := map[string]int{"A": 1, "a": 2, "b": 6}; !reflect.DeepEqual(existing, want) {
		t.Errorf("got %v, want %v", existing, want)
	}
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// TestUnknownFieldKeyTypes tests that keys which can't be stored in the unknown map cause
// an error instead of a panic.
func TestUnknownFieldKeyTypes(t *testing.T) {
	type namedString string
	type stringKeys struct {
		Unknown map[string]any `cbor:",unknown"`
	}
	type namedKeys struct {
		Unknown map[namedString]any `cbor:",unknown"`
	}
	type intKeys struct {
		Unknown map[int64]any `cbor:",unknown"`
	}
	type anyKeys struct {
		Unknown map[any]any `cbor:",unknown"`
	}
	one := uint64(1)
	for _, tc := range []struct {
		name string
		data string
		into any
		want any // nil if there should be an error
	}{
		{"text key to string", "a1616101", &stringKeys{}, &stringKeys{map[string]any{"a": one}}},
		{"text key to named string", "a1616101", &namedKeys{}, &namedKeys{map[namedString]any{"a": one}}},
		{"text key to int64", "a1616101", &intKeys{}, nil},
		{"text key to any", "a1616101", &anyKeys{}, &anyKeys{map[any]any{"a": one}}},
		{"int key to string", "a10101", &stringKeys{}, nil},
		{"int key to named string", "a10101", &namedKeys{}, nil},
		{"int key to int64", "a10101", &intKeys{}, &intKeys{map[int64]any{1: one}}},
		{"bool key to string", "a1f501", &stringKeys{}, nil},
		{"null key to string", "a1f601", &stringKeys{}, nil},
		{"null key to any", "a1f601", &anyKeys{}, &anyKeys{map[any]any{nil: one}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic: %v", r)
				}
			}()
			err := Unmarshal(mustHex(tc.data), tc.into)
			if tc.want == nil {
				var typeErr *UnmarshalTypeError
				if !errors.As(err, &typeErr) {
					t.Errorf("got error %v, want UnmarshalTypeError", err)
				}
			} else if err != nil {
				t.Error(err)
			} else if !reflect.DeepEqual(tc.into, tc.want) {
				t.Errorf("got %v, want %v", tc.into, tc.want)
			}
		})
	}
}
