package geomatch

import (
	"encoding/binary"
)

// errProto reports a malformed protobuf message in a geodata file.
var errProto = classed("malformed geodata record", ErrGeoData)

// Protobuf wire types used by the geodata formats.
const (
	wireVarint = 0
	wireI64    = 1
	wireBytes  = 2
	wireI32    = 5
)

// protoReader walks the fields of one protobuf message. It supports the
// wire types of proto3 and rejects groups.
type protoReader struct {
	b   []byte
	err error
}

// next reads the next field's number and wire type. It reports false at the
// end of the message or after an error.
func (r *protoReader) next() (num uint64, typ int, ok bool) {
	if r.err != nil || len(r.b) == 0 {
		return 0, 0, false
	}
	tag, n := binary.Uvarint(r.b)
	if n <= 0 || tag>>3 == 0 || tag>>3 >= 1<<29 {
		r.err = errProto
		return 0, 0, false
	}
	r.b = r.b[n:]
	return tag >> 3, int(tag & 7), true
}

// varint reads a varint field value.
func (r *protoReader) varint() uint64 {
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.err = errProto
		return 0
	}
	r.b = r.b[n:]
	return v
}

// bytes reads a length-delimited field value, which aliases the message.
func (r *protoReader) bytes() []byte {
	size, n := binary.Uvarint(r.b)
	if n <= 0 || size > nonNeg(len(r.b)-n) {
		r.err = errProto
		return nil
	}
	rest := r.b[n:]
	r.b = rest[size:]
	return rest[:size]
}

// skip skips a field value of wire type typ.
func (r *protoReader) skip(typ int) {
	switch typ {
	case wireVarint:
		r.varint()
	case wireBytes:
		r.bytes()
	case wireI64, wireI32:
		size := 8
		if typ == wireI32 {
			size = 4
		}
		if len(r.b) < size {
			r.err = errProto
			return
		}
		r.b = r.b[size:]
	default:
		r.err = errProto
	}
}

// fieldBytes returns the last length-delimited field num of msg, if any,
// validating the complete message.
func fieldBytes(msg []byte, num uint64) ([]byte, bool, error) {
	r := protoReader{b: msg}
	var value []byte
	var found bool
	for {
		n, t, ok := r.next()
		if !ok {
			return value, found, r.err
		}
		if n == num {
			if t != wireBytes {
				return nil, false, errProto
			}
			value = r.bytes()
			found = true
		} else {
			r.skip(t)
		}
	}
}
