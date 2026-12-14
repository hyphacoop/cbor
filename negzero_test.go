package cbor

import (
	"math"
	"reflect"
	"testing"
)

type negZeroMarshaler struct{}

func (negZeroMarshaler) MarshalCBOR() ([]byte, error) {
	return mustHexDecode("fb8000000000000000"), nil
}

func TestNoNegativeZeroDecode(t *testing.T) {
	wantErr := &UnacceptableDataItemError{
		CBORType: cborTypePrimitives.String(),
		Message:  "floating-point negative zero",
	}
	for _, tc := range []struct {
		name   string
		src    string
		dst    any
		reject bool
	}{
		{name: "float16 -0.0 into any", src: "f98000", dst: new(any), reject: true},
		{name: "float32 -0.0 into any", src: "fa80000000", dst: new(any), reject: true},
		{name: "float64 -0.0 into any", src: "fb8000000000000000", dst: new(any), reject: true},
		{name: "float64 -0.0 into float32", src: "fb8000000000000000", dst: new(float32), reject: true},
		{name: "float64 -0.0 into float64", src: "fb8000000000000000", dst: new(float64), reject: true},
		{name: "float64 -0.0 in array", src: "81fb8000000000000000", dst: new(any), reject: true},
		{name: "float64 -0.0 in map", src: "a16161fb8000000000000000", dst: new(any), reject: true},
		{name: "float64 0.0", src: "fb0000000000000000", dst: new(float64), reject: false},
		{name: "float64 -1.0", src: "fbbff0000000000000", dst: new(float64), reject: false},
		{name: "float64 smallest negative subnormal", src: "fb8000000000000001", dst: new(float64), reject: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := mustHexDecode(tc.src)

			dm, err := DecOptions{NoNegativeZero: true}.DecMode()
			if err != nil {
				t.Fatal(err)
			}
			err = dm.Unmarshal(data, tc.dst)
			if tc.reject {
				if !reflect.DeepEqual(err, wantErr) {
					t.Errorf("Unmarshal(0x%s) returned error %v, want %v", tc.src, err, wantErr)
				}
			} else if err != nil {
				t.Errorf("Unmarshal(0x%s) returned error %v", tc.src, err)
			}

			// Without the option, every case decodes.
			if err := Unmarshal(data, tc.dst); err != nil {
				t.Errorf("Unmarshal(0x%s) without NoNegativeZero returned error %v", tc.src, err)
			}
		})
	}
}

func TestNoNegativeZeroEncode(t *testing.T) {
	negZero := math.Copysign(0, -1)
	wantErr := &UnsupportedValueError{msg: "floating-point negative zero"}
	for _, tc := range []struct {
		name   string
		v      any
		reject bool
	}{
		{name: "float64 -0.0", v: negZero, reject: true},
		{name: "float32 -0.0", v: float32(negZero), reject: true},
		{name: "-0.0 in slice", v: []any{negZero}, reject: true},
		{name: "-0.0 in map", v: map[string]any{"a": negZero}, reject: true},
		{name: "-0.0 in struct", v: struct{ F float64 }{negZero}, reject: true},
		{name: "float64 0.0", v: float64(0), reject: false},
		{name: "float64 -1.0", v: float64(-1), reject: false},
		{name: "float64 smallest negative subnormal", v: -math.SmallestNonzeroFloat64, reject: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			em, err := EncOptions{NoNegativeZero: true}.EncMode()
			if err != nil {
				t.Fatal(err)
			}
			_, err = em.Marshal(tc.v)
			if tc.reject {
				if !reflect.DeepEqual(err, wantErr) {
					t.Errorf("Marshal(%v) returned error %v, want %v", tc.v, err, wantErr)
				}
			} else if err != nil {
				t.Errorf("Marshal(%v) returned error %v", tc.v, err)
			}

			// Without the option, every case encodes.
			if _, err := Marshal(tc.v); err != nil {
				t.Errorf("Marshal(%v) without NoNegativeZero returned error %v", tc.v, err)
			}
		})
	}
}

func TestNoNegativeZeroMarshaler(t *testing.T) {
	em, err := EncOptions{NoNegativeZero: true}.EncMode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := em.Marshal(negZeroMarshaler{}); err == nil {
		t.Error("Marshal() of a Marshaler returning -0.0 returned no error")
	}

	if _, err := Marshal(negZeroMarshaler{}); err != nil {
		t.Errorf("Marshal() of a Marshaler returning -0.0 without NoNegativeZero returned error %v", err)
	}
}
