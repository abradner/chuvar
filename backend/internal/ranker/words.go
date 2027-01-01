package ranker

import (
	"hash/maphash"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/blevesearch/snowballstem"
	"github.com/blevesearch/snowballstem/english"
)

// maxStemmed is the length in bytes up to which a word is stemmed. No English word
// is longer. Longer ones count as they are, so the stemmer never sees one.
const maxStemmed = 64

// text is what ranking needs of a content or a summary: how often each word is in
// it, sorted by word, and how many words it has. Stop words don't count.
type text struct {
	words  []wordCount
	length int
}

// wordCount names a word by a hash with a key that is new in each process. A table
// of all words would be simpler, but it would know the words of hidden facts, and a
// query with one of them would take a different path from a query without.
type wordCount struct {
	hash uint64
	n    uint32
}

func newText(seed maphash.Seed, s string) *text {
	var hashes []uint64
	eachWord(s, func(w string) { hashes = append(hashes, maphash.String(seed, w)) })
	slices.Sort(hashes)
	t := &text{length: len(hashes)}
	for _, h := range hashes {
		if n := len(t.words); n > 0 && t.words[n-1].hash == h {
			t.words[n-1].n++
			continue
		}
		t.words = append(t.words, wordCount{hash: h, n: 1})
	}
	t.words = slices.Clip(t.words)
	return t
}

// distinctWords returns the words of a query, each once, in the order of the query.
// The hashes have another order in each process, and adding up scores in that order
// would round them differently after a restart.
func distinctWords(seed maphash.Seed, query string) []uint64 {
	var out []uint64
	seen := map[uint64]bool{}
	eachWord(query, func(w string) {
		if h := maphash.String(seed, w); !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	})
	return out
}

// count returns how often the word is in t.
func (t *text) count(hash uint64) uint32 {
	lo, hi := 0, len(t.words)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if t.words[mid].hash < hash {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo < len(t.words) && t.words[lo].hash == hash {
		return t.words[lo].n
	}
	return 0
}

// eachWord calls do with each word of s: in lower case, stemmed, without stop
// words. A word is a run of letters and digits. Its time grows with the length of s
// and with nothing else, and it accepts any bytes: what is not valid UTF-8
// separates words, like a space.
func eachWord(s string, do func(string)) {
	var word strings.Builder
	digits := false
	end := func() {
		if word.Len() > 0 {
			if w := normalize(word.String(), digits); w != "" {
				do(w)
			}
		}
		word.Reset()
		digits = false
	}
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
			end()
		case unicode.IsLetter(r):
			word.WriteRune(unicode.ToLower(r))
		case unicode.IsNumber(r):
			word.WriteRune(r)
			digits = true
		case unicode.Is(unicode.M, r) && word.Len() > 0:
			word.WriteRune(r) // an accent written as a character of its own
		case unicode.Is(unicode.Cf, r):
			// Zero-width characters are invisible, so they don't split a word.
		default:
			end()
		}
	}
	end()
}

// normalize returns the stem of a word in lower case, or "" for a stop word. As in
// Postgres, a word with digits stays as it is.
func normalize(word string, digits bool) string {
	if stopWords[word] {
		return ""
	}
	if digits || len(word) > maxStemmed {
		return word
	}
	return orItself(snowball, word)
}

func snowball(word string) string {
	// Later versions of the algorithm, and Postgres, keep the double letter of these:
	// "added" becomes "add" and not "ad".
	if m := shortDouble.FindStringSubmatch(word); m != nil && m[1][1] == m[1][2] {
		word = m[1]
	}
	env := snowballstem.NewEnv(word)
	english.Stem(env)
	return env.Current()
}

var shortDouble = regexp.MustCompile(`^([aeo][bdfgmnprt][bdfgmnprt])(?:ed|edly|ing|ingly)$`)

// orItself returns stem(word), or the word itself if stem panics. The stemmer is
// generated code, and a fact that it can't handle must not stop apiserver.
func orItself(stem func(string) string, word string) (stemmed string) {
	defer func() {
		if recover() != nil {
			stemmed = word
		}
	}()
	return stem(word)
}

// stopWords is the English list of Postgres, which the SQL search used.
var stopWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
		i me my myself we our ours ourselves you your yours yourself yourselves he him his himself she her hers
		herself it its itself they them their theirs themselves what which who whom this that these those am is are
		was were be been being have has had having do does did doing a an the and but if or because as until while of
		at by for with about against between into through during before after above below to from up down in out on
		off over under again further then once here there when where why how all any both each few more most other
		some such no nor not only own same so than too very s t can will just don should now`) {
		m[w] = true
	}
	return m
}()
