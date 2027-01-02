// Copyright (c) 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
//
// SPDX-License-Identifier: BSD-3-Clause

package edwards25519

var (
	B = NewGeneratorPoint()
	I = NewIdentityPoint()
)

var (
	dalekScalar, _          = (&Scalar{}).SetCanonicalBytes([]byte{219, 106, 114, 9, 174, 249, 155, 89, 69, 203, 201, 93, 92, 116, 234, 187, 78, 115, 103, 172, 182, 98, 62, 103, 187, 136, 13, 100, 248, 110, 12, 4})
	dalekScalarBasepoint, _ = new(Point).SetBytes([]byte{0xf4, 0xef, 0x7c, 0xa, 0x34, 0x55, 0x7b, 0x9f, 0x72, 0x3b, 0xb6, 0x1e, 0xf9, 0x46, 0x9, 0x91, 0x1c, 0xb9, 0xc0, 0x6c, 0x17, 0x28, 0x2d, 0x8b, 0x43, 0x2b, 0x5, 0x18, 0x6a, 0x54, 0x3e, 0x48})
)

var (
	scOneBytes    = [32]byte{1}
	scOne, _      = new(Scalar).SetCanonicalBytes(scOneBytes[:])
	scMinusOne, _ = new(Scalar).SetCanonicalBytes(scalarMinusOneBytes[:])
)

// RFC 9588 Section 12.2.2.1.
const (
	spakeM = "d048032c6ea0b6d697ddc2e86bda85a33adac920f1bf18e1b0c6d166a5cecdaf"
	spakeN = "d3bfb518f44f3430f29d0c92af503865a1ed3281dc69b35dd868ba85f886c4ab"
)

// RFC 9588 Appendix C.
var spakeVectors = []struct {
	name             string
	prf, w, x, y     string
	publicX, publicY string
	t, s, k          string
}{
	{
		name:    "ShouldMatchDES3",
		prf:     "686d84730cb8679ae95416c6567c6a63f2c9cef124f7a3371ae81e11cad42a37",
		w:       "a1f1a25cbd8e3092667e2fddba8ecd24f2c9cef124f7a3371ae81e11cad42a07",
		x:       "201012d07bfd48ddfa33c4aac4fb1e229fb0d043cfe65ebfb14399091c71a723",
		y:       "500b294797b8b042aca1bedc0f5931a4f52c537b3608b2d05cc8a2372f439f25",
		publicX: "ec274df1920dc0f690c8741b794127233745444161016ef950ad75c51db58c3e",
		publicY: "d90974f1c42dac1cd4454561ac2d49af762f2ac87bf02436d461e7b661b43028",
		t:       "18f511e750c97b592acd30db7d9e5fca660389102e6bf610c1bfbed4616c8362",
		s:       "5d10705e0d1e43d5dbf30240ccfbde4a0230c70d4c79147ab0b317edad2f8ae7",
		k:       "25bde0d875f0feb5755f45ba5e857889d916ecf7476f116aa31dc3e037ec4292",
	},
	{
		name:    "ShouldMatchRC4",
		prf:     "7c86659d29cf2b2ea93bfe79c3cefb8850e82215b3ea6fcd896561d48048f49c",
		w:       "2713c1583c53861520b849bfef0525cd4fe82215b3ea6fcd896561d48048f40c",
		x:       "c8a62e7b626f44cad807b2d695450697e020d230a738c5cd5691cc781dce8754",
		y:       "18fe7c1512708c7fd06db270361f04593775bc634ceaf45347e5c11c38aae017",
		publicX: "b0bcbbdd25aa031f4608d0442dd4924be7731d49c089a8301859d77343ffb567",
		publicY: "7d1ab8aeda1a2b1f9eab8d11c0fda60b616005d0f37d1224c5f12b8649f579a5",
		t:       "7db465f1c08c64983a19f560bce966fe5306c4b447f70a5bca14612a92da1d63",
		s:       "38f8d4568090148ebc9fd17c241b4cc2769505a7ca6f3f7104417b72b5b5cf54",
		k:       "03e75edd2cd7e7677642dd68736e91700953ac55dc650e3c2a1b3b4acdb800f8",
	},
	{
		name:    "ShouldMatchAES128",
		prf:     "0d591b197b667e083c2f5f98ac891d3c9f99e710e464e62f1fb7c9b67936f3eb",
		w:       "17c2a9030afb7c37839bd4ae7fdfeb179e99e710e464e62f1fb7c9b67936f30b",
		x:       "50be049a5a570fa1459fb9f666e6fd80602e4e87790a0e567f12438a2c96c138",
		y:       "b877afe8612b406d96be85bd9f19d423e95be96c0e1e0b5824127195c3ed5917",
		publicX: "e73a443c678913eb4a0cad5cbd3086cf82f65a5a91b611e01e949f5c52efd6dd",
		publicY: "473c5b44ed2be9cb50afe1762b535b3930530489816ea6bd962622cccf39f6e8",
		t:       "9e9311d985c1355e022d7c3c694ad8d6f7ad6d647b68a90b0fe46992818002da",
		s:       "fbe08f7f96cd5d4139e7c9eccb95e79b8ace41e270a60198c007df18525b628e",
		k:       "c2f7f99997c585e6b686ceb62db42f17cc70932def3bb4cf009e36f22ea5473d",
	},
	{
		name:    "ShouldMatchAES256",
		prf:     "e902341590a1b4bb4d606a1c643cccb3f2108f1b6aa97b381012b9400c9e3f4e",
		w:       "35b35ca126156b5bf4ec8b90e9545060f2108f1b6aa97b381012b9400c9e3f0e",
		x:       "88c6c0a4f0241ef217c9788f02c32d00b72e4310748cd8fb5f94717607e6417d",
		y:       "88b859df58ef5c69bacdfe681c582754eaab09a74dc29cff50b328613c232f55",
		publicX: "23c48eaff2721051946313840723b38f563c59b92043d6ffd752f95781af0327",
		publicY: "3d51486ec1d9be69bc45386bb675c013db87fd0488f6a9cacf6b43e8c81a0641",
		t:       "6f301aacae1220e91be42868c163c5009aeea1e9d9e28afcfc339cda5e7105b5",
		s:       "9e2cc32908fc46273279ec75354b4aeafa70c3d99a4d507175ed70d80b255dda",
		k:       "cf57f58f6e60169d2ecc8f20bb923a8e4c16e5bc95b9e64b5dc870da7026321b",
	},
}

var smallOrderPoints = []struct {
	name  string
	have  string
	order int
}{
	{"ShouldHandleIdentity", "0100000000000000000000000000000000000000000000000000000000000000", 1},
	{"ShouldHandleOrder2", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", 2},
	{"ShouldHandleOrder4", "0000000000000000000000000000000000000000000000000000000000000000", 4},
	{"ShouldHandleOrder4Negative", "0000000000000000000000000000000000000000000000000000000000000080", 4},
	{"ShouldHandleOrder8First", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", 8},
	{"ShouldHandleOrder8FirstNegative", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", 8},
	{"ShouldHandleOrder8Second", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", 8},
	{"ShouldHandleOrder8SecondNegative", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", 8},
}
