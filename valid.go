// Copyright (c) Faye Amacker. All rights reserved.
// Licensed under the MIT License. See LICENSE in the project root for license information.

package cbor

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"strconv"
	"unicode/utf8"

	"github.com/x448/float16"
)

// SyntaxError is a description of a CBOR syntax error.
type SyntaxError struct {
	msg string
}

func (e *SyntaxError) Error() string { return e.msg }

// SemanticError is a description of a CBOR semantic error.
type SemanticError struct {
	msg string
}

func (e *SemanticError) Error() string { return e.msg }

// MaxNestedLevelError indicates exceeded max nested level of any combination of CBOR arrays/maps/tags.
type MaxNestedLevelError struct {
	maxNestedLevels int
}

func (e *MaxNestedLevelError) Error() string {
	return "cbor: exceeded max nested level " + strconv.Itoa(e.maxNestedLevels)
}

// MaxArrayElementsError indicates exceeded max number of elements for CBOR arrays.
type MaxArrayElementsError struct {
	maxArrayElements int
}

func (e *MaxArrayElementsError) Error() string {
	return "cbor: exceeded max number of elements " + strconv.Itoa(e.maxArrayElements) + " for CBOR array"
}

// MaxMapPairsError indicates exceeded max number of key-value pairs for CBOR maps.
type MaxMapPairsError struct {
	maxMapPairs int
}

func (e *MaxMapPairsError) Error() string {
	return "cbor: exceeded max number of key-value pairs " + strconv.Itoa(e.maxMapPairs) + " for CBOR map"
}

// IndefiniteLengthError indicates found disallowed indefinite length items.
type IndefiniteLengthError struct {
	t cborType
}

func (e *IndefiniteLengthError) Error() string {
	return "cbor: indefinite-length " + e.t.String() + " isn't allowed"
}

// TagsMdError indicates found disallowed CBOR tags.
type TagsMdError struct {
}

func (e *TagsMdError) Error() string {
	return "cbor: CBOR tag isn't allowed"
}

// ExtraneousDataError indicates found extraneous data following well-formed CBOR data item.
type ExtraneousDataError struct {
	numOfBytes int // number of bytes of extraneous data
	index      int // location of extraneous data
}

func (e *ExtraneousDataError) Error() string {
	return "cbor: " + strconv.Itoa(e.numOfBytes) + " bytes of extraneous data starting at index " + strconv.Itoa(e.index)
}

// wellformed checks whether the CBOR data item is well-formed.
// allowExtraData indicates if extraneous data is allowed after the CBOR data item.
// - use allowExtraData = true when using Decoder.Decode()
// - use allowExtraData = false when using Unmarshal()
func (d *decoder) wellformed(allowExtraData bool, checkBuiltinTags bool) error {
	if len(d.data) == d.off {
		return io.EOF
	}
	_, err := d.wellformedInternal(0, checkBuiltinTags)
	if err == nil {
		if !allowExtraData && d.off != len(d.data) {
			err = &ExtraneousDataError{len(d.data) - d.off, d.off}
		}
	}
	return err
}

// wellformedInternal checks data's well-formedness and returns max depth and error.
func (d *decoder) wellformedInternal(depth int, checkBuiltinTags bool) (int, error) { //nolint:gocyclo
	t, ai, val, indefiniteLength, err := d.wellformedHeadWithIndefiniteLengthFlag()
	if err != nil {
		return 0, err
	}

	if d.dm.enforceIntPrefEnc && !indefiniteLength && t != cborTypePrimitives {
		// val is the integer, the string length, the tag num, etc
		// ai is "additional information": https://www.rfc-editor.org/rfc/rfc8949.html#section-3

		if ai > maxAdditionalInformationWithoutArgument {
			// val is not in the smallest possible encoding, so check

			// https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1
			// Note this seamlessly handles negative numbers as well
			switch ai {
			case additionalInformationWith1ByteArgument:
				if val <= 23 {
					return 0, &UnacceptableDataItemError{t.String(), "integer not in smallest encoding"}
				}
			case additionalInformationWith2ByteArgument:
				if val <= 255 {
					return 0, &UnacceptableDataItemError{t.String(), "integer not in smallest encoding"}
				}
			case additionalInformationWith4ByteArgument:
				if val <= 65535 {
					return 0, &UnacceptableDataItemError{t.String(), "integer not in smallest encoding"}
				}
			case additionalInformationWith8ByteArgument:
				if val <= 4294967295 {
					return 0, &UnacceptableDataItemError{t.String(), "integer not in smallest encoding"}
				}
			default:
				panic("cbor: wellformedInternal: shouldn't be here!")
			}
		}
	}

	switch t {
	case cborTypeByteString, cborTypeTextString:
		if indefiniteLength {
			if d.dm.indefLength == IndefLengthForbidden {
				return 0, &IndefiniteLengthError{t}
			}
			return d.wellformedIndefiniteString(t, depth, checkBuiltinTags)
		}
		valInt := int(val)
		if valInt < 0 {
			// Detect integer overflow
			return 0, errors.New("cbor: " + t.String() + " length " + strconv.FormatUint(val, 10) + " is too large, causing integer overflow")
		}
		if len(d.data)-d.off < valInt { // valInt+off may overflow integer
			return 0, io.ErrUnexpectedEOF
		}
		if d.dm.enforceUTF8 && t == cborTypeTextString && !utf8.Valid(d.data[d.off:d.off+valInt]) {
			return 0, &SemanticError{"cbor: invalid UTF-8 string"}
		}
		d.off += valInt

	case cborTypeArray, cborTypeMap:
		depth++
		if depth > d.dm.maxNestedLevels {
			return 0, &MaxNestedLevelError{d.dm.maxNestedLevels}
		}

		if indefiniteLength {
			if d.dm.indefLength == IndefLengthForbidden {
				return 0, &IndefiniteLengthError{t}
			}
			return d.wellformedIndefiniteArrayOrMap(t, depth, checkBuiltinTags)
		}

		valInt := int(val)
		if valInt < 0 {
			// Detect integer overflow
			return 0, errors.New("cbor: " + t.String() + " length " + strconv.FormatUint(val, 10) + " is too large, it would cause integer overflow")
		}

		if t == cborTypeArray {
			if valInt > d.dm.maxArrayElements {
				return 0, &MaxArrayElementsError{d.dm.maxArrayElements}
			}
		} else {
			if valInt > d.dm.maxMapPairs {
				return 0, &MaxMapPairsError{d.dm.maxMapPairs}
			}
		}

		// Enforce sort order if needed
		var prevKey []byte // CBOR bytes including type info

		count := 1
		if t == cborTypeMap {
			count = 2
		}
		maxDepth := depth
		for j := 0; j < valInt; j++ {
			for i := 0; i < count; i++ {
				if t == cborTypeMap && i == 0 {
					// It's a key
					if err := d.acceptableMapKey(); err != nil {
						return 0, err
					}

				}
				start := d.off

				var dpt int
				if dpt, err = d.wellformedInternal(depth, checkBuiltinTags); err != nil {
					return 0, err
				}
				if dpt > maxDepth {
					maxDepth = dpt // Save max depth
				}

				if t == cborTypeMap && i == 0 && d.dm.enforceSort {
					// Measure bounds of next data item (map key), including head
					end := d.off
					// Check sort (bytewise lexicographic)
					if prevKey != nil {
						cmp := bytes.Compare(prevKey, d.data[start:end])
						if cmp > 0 {
							return 0, &UnacceptableDataItemError{"map", "keys must be sorted"}
						}
						// Duplicate keys are always next to each other in a sorted map
						if cmp == 0 && d.dm.dupMapKey == DupMapKeyEnforcedAPF {
							kd := decoder{data: prevKey, dm: d.dm}
							key, _ := kd.parse(true)
							return 0, &DupMapKeyError{key, j}
						}
					}
					prevKey = d.data[start:end]
				}
			}
		}
		depth = maxDepth

	case cborTypeTag:
		if d.dm.tagsMd == TagsForbidden {
			return 0, &TagsMdError{}
		} else if d.dm.tagsMd == TagsLimited && d.dm.tags == nil {
			// Only registered tags are allowed but no tags are registered
			return 0, &UnacceptableDataItemError{
				cborTypeTag.String(),
				"TagsLimited means only registered tags are allowed",
			}
		}

		tagNum := val
		tagNums := []uint64{tagNum}

		// Scan nested tag numbers to avoid recursion.
		for {
			if len(d.data) == d.off { // Tag number must be followed by tag content.
				return 0, io.ErrUnexpectedEOF
			}
			if checkBuiltinTags {
				err = validBuiltinTag(tagNum, d.data[d.off])
				if err != nil {
					return 0, err
				}
			}

			// Fast path for one specific tag num
			if d.dm.tagsMd == TagsLimited && d.dm.tags.getTypeFromTagNum([]uint64{tagNum}) == nil {
				// This tag number is not registered
				return 0, &UnacceptableDataItemError{
					cborTypeTag.String(),
					"TagsLimited means only registered tags are allowed",
				}
			}

			if d.dm.bignumTag == BignumTagForbidden && (tagNum == 2 || tagNum == 3) {
				return 0, &UnacceptableDataItemError{
					CBORType: cborTypeTag.String(),
					Message:  "bignum",
				}
			}
			if getType(d.data[d.off]) != cborTypeTag {
				break
			}
			if _, _, tagNum, err = d.wellformedHead(); err != nil {
				return 0, err
			}
			tagNums = append(tagNums, tagNum)
			depth++
			if depth > d.dm.maxNestedLevels {
				return 0, &MaxNestedLevelError{d.dm.maxNestedLevels}
			}
		}

		// Do proper check of nested tag numbers
		var item *tagItem
		if d.dm.tags != nil {
			item = d.dm.tags.getTagItemFromTagNum(tagNums)
		}
		if d.dm.tagsMd == TagsLimited && item == nil {
			// Not registered
			return 0, &UnacceptableDataItemError{
				cborTypeTag.String(),
				"TagsLimited means only registered tags are allowed",
			}
		}

		// Check tag content.
		start := d.off
		if depth, err = d.wellformedInternal(depth, checkBuiltinTags); err != nil {
			return 0, err
		}
		if item != nil && item.opts.Validate != nil {
			if err = item.opts.Validate(d.data[start:d.off]); err != nil {
				return 0, err
			}
		}
		return depth, nil

	case cborTypePrimitives:
		if d.dm.simpleValues != nil && ai <= 24 && d.dm.simpleValues.rejected[val] {
			return 0, &UnacceptableDataItemError{
				cborTypePrimitives.String(),
				"simple value " + strconv.FormatInt(int64(val), 10) + " is not recognized",
			}
		}
	}

	return depth, nil
}

// wellformedIndefiniteString checks indefinite length byte/text string's well-formedness and returns max depth and error.
func (d *decoder) wellformedIndefiniteString(t cborType, depth int, checkBuiltinTags bool) (int, error) {
	var err error
	for {
		if len(d.data) == d.off {
			return 0, io.ErrUnexpectedEOF
		}
		if isBreakFlag(d.data[d.off]) {
			d.off++
			break
		}
		// Peek ahead to get next type and indefinite length status.
		nt, ai := parseInitialByte(d.data[d.off])
		if t != nt {
			return 0, &SyntaxError{"cbor: wrong element type " + nt.String() + " for indefinite-length " + t.String()}
		}
		if additionalInformation(ai).isIndefiniteLength() {
			return 0, &SyntaxError{"cbor: indefinite-length " + t.String() + " chunk is not definite-length"}
		}
		if depth, err = d.wellformedInternal(depth, checkBuiltinTags); err != nil {
			return 0, err
		}
	}
	return depth, nil
}

// wellformedIndefiniteArrayOrMap checks indefinite length array/map's well-formedness and returns max depth and error.
func (d *decoder) wellformedIndefiniteArrayOrMap(t cborType, depth int, checkBuiltinTags bool) (int, error) {
	var err error
	maxDepth := depth
	i := 0
	for {
		if len(d.data) == d.off {
			return 0, io.ErrUnexpectedEOF
		}
		if isBreakFlag(d.data[d.off]) {
			d.off++
			break
		}
		var dpt int
		if dpt, err = d.wellformedInternal(depth, checkBuiltinTags); err != nil {
			return 0, err
		}
		if dpt > maxDepth {
			maxDepth = dpt
		}
		i++
		if t == cborTypeArray {
			if i > d.dm.maxArrayElements {
				return 0, &MaxArrayElementsError{d.dm.maxArrayElements}
			}
		} else {
			if i%2 == 0 && i/2 > d.dm.maxMapPairs {
				return 0, &MaxMapPairsError{d.dm.maxMapPairs}
			}
		}
	}
	if t == cborTypeMap && i%2 == 1 {
		return 0, &SyntaxError{"cbor: unexpected \"break\" code"}
	}
	return maxDepth, nil
}

func (d *decoder) wellformedHeadWithIndefiniteLengthFlag() (
	t cborType,
	ai byte,
	val uint64,
	indefiniteLength bool,
	err error,
) {
	t, ai, val, err = d.wellformedHead()
	if err != nil {
		return
	}
	indefiniteLength = additionalInformation(ai).isIndefiniteLength()
	return
}

func (d *decoder) wellformedHead() (t cborType, ai byte, val uint64, err error) {
	dataLen := len(d.data) - d.off
	if dataLen == 0 {
		return 0, 0, 0, io.ErrUnexpectedEOF
	}

	t, ai = parseInitialByte(d.data[d.off])
	val = uint64(ai)
	d.off++
	dataLen--

	if ai <= maxAdditionalInformationWithoutArgument {
		return t, ai, val, nil
	}

	if ai == additionalInformationWith1ByteArgument {
		const argumentSize = 1
		if dataLen < argumentSize {
			return 0, 0, 0, io.ErrUnexpectedEOF
		}
		val = uint64(d.data[d.off])
		d.off++
		if t == cborTypePrimitives && val < 32 {
			return 0, 0, 0, &SyntaxError{"cbor: invalid simple value " + strconv.Itoa(int(val)) + " for type " + t.String()}
		}
		return t, ai, val, nil
	}

	if ai == additionalInformationWith2ByteArgument {
		const argumentSize = 2
		if dataLen < argumentSize {
			return 0, 0, 0, io.ErrUnexpectedEOF
		}
		val = uint64(binary.BigEndian.Uint16(d.data[d.off : d.off+argumentSize]))
		d.off += argumentSize
		if t == cborTypePrimitives {
			if d.dm.float64Only {
				return 0, 0, 0, &UnacceptableDataItemError{
					CBORType: t.String(),
					Message:  "float smaller than 64 bits",
				}
			}
			if err := d.acceptableFloat(float64(float16.Frombits(uint16(val)).Float32())); err != nil {
				return 0, 0, 0, err
			}
		}
		return t, ai, val, nil
	}

	if ai == additionalInformationWith4ByteArgument {
		const argumentSize = 4
		if dataLen < argumentSize {
			return 0, 0, 0, io.ErrUnexpectedEOF
		}
		val = uint64(binary.BigEndian.Uint32(d.data[d.off : d.off+argumentSize]))
		d.off += argumentSize
		if t == cborTypePrimitives {
			if d.dm.float64Only {
				return 0, 0, 0, &UnacceptableDataItemError{
					CBORType: t.String(),
					Message:  "float smaller than 64 bits",
				}
			}
			if err := d.acceptableFloat(float64(math.Float32frombits(uint32(val)))); err != nil {
				return 0, 0, 0, err
			}
		}
		return t, ai, val, nil
	}

	if ai == additionalInformationWith8ByteArgument {
		const argumentSize = 8
		if dataLen < argumentSize {
			return 0, 0, 0, io.ErrUnexpectedEOF
		}
		val = binary.BigEndian.Uint64(d.data[d.off : d.off+argumentSize])
		d.off += argumentSize
		if t == cborTypePrimitives {
			if err := d.acceptableFloat(math.Float64frombits(val)); err != nil {
				return 0, 0, 0, err
			}
		} else if t == cborTypePositiveInt || t == cborTypeNegativeInt {
			if d.dm.int64RangeOnly && val > math.MaxInt64 {
				// This catches positive int that's too large or negative int that's too small
				return 0, 0, 0, &UnacceptableDataItemError{"integer", "outside int64 range"}
			}
		}
		return t, ai, val, nil
	}

	if additionalInformation(ai).isIndefiniteLength() {
		switch t {
		case cborTypePositiveInt, cborTypeNegativeInt, cborTypeTag:
			return 0, 0, 0, &SyntaxError{"cbor: invalid additional information " + strconv.Itoa(int(ai)) + " for type " + t.String()}
		case cborTypePrimitives: // 0xff (break code) should not be outside wellformedIndefinite().
			return 0, 0, 0, &SyntaxError{"cbor: unexpected \"break\" code"}
		}
		return t, ai, val, nil
	}

	// ai == 28, 29, 30
	return 0, 0, 0, &SyntaxError{"cbor: invalid additional information " + strconv.Itoa(int(ai)) + " for type " + t.String()}
}

func (d *decoder) acceptableFloat(f float64) error {
	if d.dm.noFloats {
		return &UnacceptableDataItemError{
			CBORType: cborTypePrimitives.String(),
			Message:  "float",
		}
	}
	switch {
	case d.dm.nanDec == NaNDecodeForbidden && math.IsNaN(f):
		return &UnacceptableDataItemError{
			CBORType: cborTypePrimitives.String(),
			Message:  "floating-point NaN",
		}
	case d.dm.infDec == InfDecodeForbidden && math.IsInf(f, 0):
		return &UnacceptableDataItemError{
			CBORType: cborTypePrimitives.String(),
			Message:  "floating-point infinity",
		}
	case d.dm.noNegativeZero && f == 0 && math.Signbit(f):
		return &UnacceptableDataItemError{
			CBORType: cborTypePrimitives.String(),
			Message:  "floating-point negative zero",
		}
	}
	return nil
}

func (d *decoder) acceptableMapKey() error {
	if !d.dm.mapKeyTypeStrict {
		return nil
	}
	if len(d.data) <= d.off {
		// No more data
		return io.ErrUnexpectedEOF
	}
	if d.nextCBORNil() {
		return &InvalidMapKeyTypeError{"null"}
	}
	keyType := getType(d.data[d.off])
	if keyType == cborTypeTag {
		return &InvalidMapKeyTypeError{"tag"}
	}
	// XXX: special case for us
	if d.dm.defaultMapType != nil && keyType != cborTypeTextString {
		return &InvalidMapKeyTypeError{"not string"}
	}
	return nil
}
