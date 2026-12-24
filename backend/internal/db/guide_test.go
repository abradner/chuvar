package db

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The guide says which things are chuvar's own, so that nobody drops one of them.
func TestGuideNamesEverythingOfChuvars(t *testing.T) {
	guide, err := os.ReadFile("../../../docs/operations.md")
	require.NoError(t, err)
	_, step, found := strings.Cut(string(guide), "4. **If something of chuvar's own is on the list, don't drop it and don't move it.**")
	require.True(t, found, "the step is gone")
	step, _, found = strings.Cut(step, "\n   - *")
	require.True(t, found, "the step has another shape")
	var named []string
	for _, name := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(step, -1) {
		if name[1] != "public.grants" { // where the trigger is
			named = append(named, name[1])
		}
	}

	rows, err := adminPool(t).Query(context.Background(), `
		SELECT relname::text FROM pg_class c WHERE relnamespace = 'public'::regnamespace AND relkind NOT IN ('i', 'I', 't', 'c')
			AND NOT EXISTS (SELECT FROM pg_depend WHERE classid = 'pg_class'::regclass AND objid = c.oid AND (deptype = 'e' OR relkind = 'S' AND deptype IN ('a', 'i')))
		UNION ALL SELECT proname FROM pg_proc p WHERE pronamespace = 'public'::regnamespace
			AND NOT EXISTS (SELECT FROM pg_depend WHERE classid = 'pg_proc'::regclass AND objid = p.oid AND deptype = 'e')
		UNION ALL SELECT tgname FROM pg_trigger JOIN pg_class c ON c.oid = tgrelid WHERE relnamespace = 'public'::regnamespace AND NOT tgisinternal`)
	require.NoError(t, err)
	var there []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		there = append(there, name)
	}
	require.NoError(t, rows.Err())
	require.ElementsMatch(t, there, named, "docs/operations.md, \"When chuvar refuses because of the schema public\", step 4")
}
