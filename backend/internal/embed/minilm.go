package embed

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// miniLM is the model that LocalModel expects: all-MiniLM-L6-v2, rounded to 8
// bits, with the mean of its word pieces as the vector. Why this one:
// docs/curation-model-spike.md. bin/fetch-embedding-model fetches the file.
var miniLM = Identity{
	Name:    "all-MiniLM-L6-v2/Q8_0/mean",
	Version: "leliuga/all-MiniLM-L6-v2-GGUF:ddf2e25d5b8530422e7b14aa39f33a657ff9aec0",
	SHA256:  "e5ec722e8c82dc4ffaf965175ca472f5da3f97b695590b5b0780bdbfa29bcaf3",
}

const (
	// maxPieces is how many word pieces the model's authors let it read at most.
	// llama-server takes twice as many and says nothing, but the model was not
	// made for what comes after these.
	maxPieces = 256

	// The model's own numbers for three word pieces: the one before each text,
	// the one after it, and the one that stands for every word that has a
	// character in it that the model doesn't know: for most emoji, and then
	// "allergic to 💊" and "allergic to 🥜" are the same. The first two count for
	// maxPieces.
	startPiece   = 101
	endPiece     = 102
	unknownPiece = 100
	framePieces  = 2
)

// readable reports whether the model gets to see every character of text as what
// it is. This is about what llama-server loses without saying so; for a character
// that the model doesn't know at all, it gives unknownPiece.
//
// Before it looks for word pieces, llama-server takes each character apart as
// Unicode does, keeps the first part only, and drops marks that stand alone. In
// Latin script that is the accent. Elsewhere it is part of the word: of a Korean
// syllable only the first consonant is left, so that "allergic to apples" and
// "allergic to towels" are the same in Korean. Japanese loses what tells ga from
// ka, Hindi its vowels. Some scripts lose little or nothing, but this is an
// English model, and nobody has looked at what it makes of them. So letters have
// to be in Latin script, or in none, like the µ of µg. Greek letters are refused
// in units and formulas too.
func readable(text string) bool {
	latin := false // whether the last letter can have an accent after it
	for _, r := range text {
		switch {
		case unicode.IsLetter(r):
			if !unicode.In(r, unicode.Latin, unicode.Common) {
				return false
			}
			latin = true
		case unicode.Is(unicode.Variation_Selector, r):
			// Says how the sign before it is to be drawn.
		case unicode.IsMark(r):
			if !latin || !unicode.Is(unicode.Inherited, r) {
				return false
			}
		case strings.ContainsRune(negated, r), unicode.Is(unicode.Co, r), r == utf8.RuneError:
			// The last two are dropped: characters that only some fonts have, and
			// the one that stands for a broken character. A byte that is not UTF-8
			// reads as that one too.
			return false
		default:
			latin = false
		}
	}
	return true
}

// negated are the signs that lose the stroke that says "not": ≠ becomes =. They
// are all that Unicode takes apart into a sign and a stroke, but for one that
// the model doesn't know.
const negated = "↚↛↮⇍⇎⇏∄∉∌∤∦≁≄≇≉≠≢≭≮≯≰≱≴≵≸≹⊀⊁⊄⊅⊈⊉⊬⊭⊮⊯⋠⋡⋢⋣⋪⋫⋬⋭"

// The probe is a fixed sentence that goes along with every text. Its vector is
// compared with probeVector, all of it.
//
// What that shows: the vectors in this answer are from this model, or one that
// is very near to it, and from the mean of its word pieces. In one trial on a
// Mac, --pooling cls gave a cosine below 0.79, and bge-small one below 0.98.
//
// What it doesn't show: that the model's file is the one with the sum in miniLM.
// The same model rounded in another way (F16, say) is expected to pass, as the
// difference can be as small as that between two processors. For the file there
// is only bin/fetch-embedding-model, and the operator, who starts llama-server
// with it. And it is no proof against a program that wants to be taken for the
// model: that one can send these numbers.
const (
	probeText = "The quick brown fox jumps over the lazy dog."

	// probePieces is how many word pieces that is, with those around it.
	probePieces = 12

	// probeLikeness is the lowest cosine that passes. A Mac's graphics processor
	// and its main one give vectors whose numbers differ by 0.0031 at most, and
	// that is 0.998 or more. That was one Mac; nobody has measured it on Linux.
	probeLikeness = 0.998
)

// isProbe reports whether vec, which is of length 1, is the model's vector of
// probeText.
func isProbe(vec []float32) bool {
	var cosine float64
	for i, want := range probeVector {
		cosine += float64(vec[i]) * float64(want)
	}
	return cosine >= probeLikeness
}

// probeVector is what llama.cpp b10360 gives for probeText on a Mac's graphics
// processor, rounded to four places.
var probeVector = [Dim]float32{
	0.0420, 0.0595, 0.0483, 0.0767, 0.0264, -0.0392, -0.0022, -0.0603,
	-0.0007, 0.0230, 0.0471, 0.0566, -0.0387, -0.0260, 0.0080, -0.0259,
	-0.0380, -0.0359, 0.0737, -0.0491, -0.0582, -0.0622, 0.0321, 0.0215,
	-0.0705, -0.0338, -0.0693, -0.0495, 0.0753, -0.1103, -0.0128, 0.0390,
	-0.0297, 0.0154, -0.0322, -0.0800, 0.0595, 0.0025, 0.0392, 0.0258,
	0.0498, -0.0021, -0.0449, 0.0305, -0.1028, 0.0509, -0.0815, -0.0099,
	0.0088, 0.0143, -0.0406, -0.0283, 0.0108, 0.0677, 0.0687, -0.0072,
	-0.0064, -0.0426, 0.0511, -0.0139, 0.0097, 0.0413, 0.0210, 0.0099,
	0.0282, 0.0184, -0.0273, -0.0707, -0.1054, -0.0011, 0.0158, -0.0569,
	-0.0147, 0.0010, 0.0022, -0.0265, 0.0484, -0.0500, 0.0624, 0.0151,
	-0.0271, -0.0466, -0.0481, 0.0377, 0.0393, 0.0006, 0.0306, 0.0202,
	-0.0126, -0.0288, -0.0293, -0.0677, -0.0509, 0.0209, 0.0120, 0.0000,
	0.0174, -0.0432, -0.0457, -0.0007, 0.0135, 0.0203, 0.1202, 0.0231,
	-0.0218, -0.0335, -0.0050, -0.0008, 0.1006, 0.0158, -0.0042, -0.0161,
	-0.0045, 0.0960, 0.0278, 0.0216, -0.0721, -0.0233, -0.0457, -0.1072,
	0.0694, 0.1318, -0.0794, 0.0074, -0.0236, -0.0483, -0.0284, -0.0000,
	0.0725, -0.0214, -0.0864, -0.0710, -0.0626, -0.0720, -0.0066, -0.0222,
	-0.0294, 0.0476, -0.0801, -0.0014, 0.0126, -0.0280, -0.0324, -0.1134,
	-0.0087, -0.0105, 0.0323, 0.0592, 0.0328, 0.1074, -0.0370, -0.0302,
	0.0520, -0.0221, -0.0706, -0.0205, -0.0239, 0.0487, -0.0363, -0.0468,
	-0.0414, 0.1106, -0.0146, -0.1181, 0.0575, -0.0626, -0.0288, 0.0603,
	-0.0014, 0.0166, 0.0280, 0.0244, -0.0649, -0.0107, 0.0273, 0.0117,
	-0.0005, 0.0193, -0.0306, 0.0070, 0.0518, -0.0472, -0.0647, 0.0958,
	0.0752, -0.0266, -0.0360, 0.1016, 0.0191, -0.0364, 0.0033, -0.0502,
	0.1491, -0.0607, -0.0857, 0.0083, -0.0123, 0.0786, 0.0181, 0.0417,
	0.0359, -0.1323, 0.0354, -0.0208, 0.0119, -0.0389, 0.0479, -0.0160,
	0.1221, -0.0809, -0.0463, 0.0405, -0.0187, 0.0673, 0.0063, 0.0221,
	-0.0138, -0.0464, -0.0391, -0.0058, 0.0534, -0.0375, 0.0707, 0.0000,
	0.1051, -0.0470, 0.0682, 0.0659, -0.0465, 0.0494, -0.0134, 0.0321,
	-0.0919, 0.0498, -0.0332, 0.0142, -0.0015, -0.0054, 0.1040, 0.0004,
	0.0543, -0.0109, 0.0227, 0.0127, -0.0521, 0.0323, -0.0001, 0.0642,
	0.0380, 0.0580, 0.0843, -0.0194, -0.0237, -0.1008, -0.0384, -0.0602,
	0.0016, -0.0434, 0.0260, 0.0636, -0.0395, -0.0068, -0.0021, -0.0987,
	0.0195, -0.0009, 0.0155, 0.0703, 0.0316, 0.0064, -0.0553, 0.0519,
	-0.0436, 0.0460, -0.0090, 0.0329, 0.0507, 0.0284, -0.0532, -0.0548,
	0.0001, -0.0271, 0.0341, -0.0201, 0.0137, 0.0311, 0.0149, -0.0012,
	-0.0153, -0.0883, -0.0689, -0.0417, 0.0775, -0.0714, -0.0068, 0.0223,
	0.0125, -0.0788, 0.0061, 0.0827, 0.1127, 0.0020, 0.0883, -0.0408,
	0.0149, -0.0101, -0.0084, 0.0118, -0.0674, 0.0402, -0.1161, 0.0638,
	0.0416, -0.0649, 0.0214, 0.0809, 0.0529, 0.0769, -0.0125, -0.0000,
	-0.0446, 0.0089, -0.0883, 0.0439, 0.0729, 0.0161, -0.0401, 0.0194,
	0.0846, -0.0368, 0.0292, 0.0297, 0.0643, 0.0297, -0.0154, 0.0179,
	-0.0332, 0.0165, 0.0336, 0.1770, -0.0178, -0.0599, -0.0149, -0.0238,
	-0.0440, -0.0284, -0.0907, -0.0014, -0.0256, 0.0081, -0.0516, 0.0861,
	-0.0840, 0.0097, 0.0399, 0.0406, 0.1047, -0.0023, 0.0186, 0.0040,
	0.0135, 0.0446, -0.0212, -0.0136, -0.0684, -0.0043, -0.0312, -0.1056,
	0.0688, -0.0427, -0.0470, -0.0359, 0.0454, 0.0616, -0.0646, -0.0068,
	-0.0179, -0.0629, -0.0396, 0.0351, 0.0557, 0.0531, 0.0567, 0.1018,
}
