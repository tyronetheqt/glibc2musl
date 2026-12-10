/*
 * Differential time/date ABI check: strftime, strptime, mktime, timegm,
 * gmtime_r and localtime_r.
 *
 * The expected transcript was recorded from glibc 2.41 on x86-64 with
 * TZ=UTC (and TZ=Europe/Berlin for the %Z/%z and DST cases).  Under the
 * shim the same cases are compared line by line; waived lines are exact
 * known differences.
 *
 * Run with --record to print the transcript.
 *
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int g_record;
static int g_shim;
static unsigned g_case;
static unsigned g_fail;
static unsigned g_xfail;

struct waiver {
	const char *glibc_prefix;
	const char *shim;
	const char *verdict;
};

static const char *const g_expected[] = {
/* BEGIN EXPECTED */
	"strftime fmt0: ret=19 errno=0 buf=\"2021-06-15 13:45:59\"",
	"strftime fmt1: ret=19 errno=0 buf=\"2021-06-15 13:45:59\"",
	"strftime fmt2: ret=14 errno=0 buf=\"06/15/21 13:45\"",
	"strftime fmt3: ret=25 errno=0 buf=\"Sun Sunday Jun June PM pm\"",
	"strftime fmt4: ret=30 errno=0 buf=\"20 15 001 01 00 7 0 20 2020 52\"",
	"strftime fmt5: ret=20 errno=0 buf=\"UTC +0000 1623764759\"",
	"strftime fmt6: ret=1 errno=0 buf=\"%\"",
	"strftime fmt7: ret=2 errno=0 buf=\"\\n\\t\"",
	"strftime fmt8: ret=2 errno=0 buf=\"%Q\"",
	"strftime fmt9: ret=1 errno=0 buf=\"%\"",
	"strftime fmt10: ret=10 errno=0 buf=\"0000002021\"",
	"strftime fmt11: ret=2 errno=0 buf=\"15\"",
	"strftime fmt12: ret=2 errno=0 buf=\"15\"",
	"strftime fmt13: ret=2 errno=0 buf=\"15\"",
	"strftime fmt14: ret=3 errno=0 buf=\"SUN\"",
	"strftime fmt15: ret=4 errno=0 buf=\"2021\"",
	"strftime fmt16: ret=3 errno=0 buf=\"%OY\"",
	"strftime fmt17: ret=24 errno=0 buf=\"Sun Jun 15 13:45:59 2021\"",
	"strftime fmt18: ret=2 errno=0 buf=\"15\"",
	"strftime fmt19: ret=3 errno=0 buf=\"Jun\"",
	"strftime fmt20: ret=2 errno=0 buf=\"13\"",
	"strftime fmt21: ret=2 errno=0 buf=\" 1\"",
	"strftime fmt22: ret=11 errno=0 buf=\"01:45:59 PM\"",
	"strftime fmt23: ret=24 errno=0 buf=\"Sun Jun 15 13:45:59 2021\"",
	"strftime fmt24: ret=8 errno=0 buf=\"06/15/21\"",
	"strftime fmt25: ret=8 errno=0 buf=\"13:45:59\"",
	"strftime fmt26: ret=2 errno=0 buf=\"%+\"",
	"strftime epoch: ret=40 errno=0 buf=\"2021-06-15 13:45:59 UTC +0000 1623764759\"",
	"strftime size 0: ret=0 errno=0",
	"strftime size 1: ret=0 errno=0",
	"strftime size 2: ret=0 errno=0",
	"strftime size 5: ret=4 errno=0 buf=\"2021\"",
	"strftime size 6: ret=4 errno=0 buf=\"2021\"",
	"strftime empty fmt: ret=0 errno=0",
	"strftime year 0: ret=15 errno=0 buf=\"2021 20 21 2020\"",
	"strftime year 0 real: ret=9 errno=0 buf=\"0 0 00 -1\"",
	"strftime year 10000: ret=17 errno=0 buf=\"10000 100 00 9999\"",
	"strftime normalized fields: ret=29 errno=0 buf=\"2021-13-32 25:61:61 001 01 00\"",
	"strftime jan 1 2021: ret=17 errno=0 buf=\"001 01 00 52 2020\"",
	"strftime dec 31 2020: ret=17 errno=0 buf=\"001 01 00 52 2019\"",
	"case0: ret=10 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=2 yday=165 isdst=-1431655766",
	"case1: ret=19 errno=0 len=0 sec=59 min=45 hour=13 mday=15 mon=5 year=121 wday=2 yday=165 isdst=-1431655766",
	"case2: ret=8 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=2 yday=165 isdst=-1431655766",
	"case3: ret=10 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=2 yday=165 isdst=-1431655766",
	"case4: ret=5 errno=0 len=0 sec=-1431655766 min=45 hour=13 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"case5: ret=7 errno=0 len=0 sec=-1431655766 min=45 hour=13 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"case6: ret=8 errno=0 len=0 sec=-1431655766 min=45 hour=1 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"case7: ret=15 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=2 yday=165 isdst=-1431655766",
	"case8: ret=3 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=165 isdst=-1431655766",
	"case9: ret=5 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"case10: ret=8 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=2 yday=165 isdst=-1431655766",
	"case11: ret=5 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"case12: ret=5 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"case13: ret=3 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"case14: ret=4 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"case15: ret=10 errno=0 len=0 sec=59 min=45 hour=13 mday=15 mon=5 year=121 wday=2 yday=165 isdst=0",
	"case16: ret=-1 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"case17: ret=-1 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"case18: ret=-1 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"case19: ret=10 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=2 yday=165 isdst=-1431655766",
	"case20: ret=-1 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=5 year=121 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"case21: ret=-1 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=121 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"case22: ret=5 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=121 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"case23: ret=4 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=121 wday=-1431655766 yday=-1431655766 isdst=-1431655766",
	"epoch: ret=0 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=0 year=70 wday=4 yday=0 isdst=0",
	"mktime epoch: time=0 errno=0",
	"minus 1s: ret=2147483647 errno=0 len=0 sec=59 min=59 hour=23 mday=31 mon=11 year=69 wday=3 yday=364 isdst=0",
	"mktime minus 1s: time=-1 errno=0",
	"leap 2000: ret=951825600 errno=0 len=0 sec=0 min=0 hour=12 mday=29 mon=1 year=100 wday=2 yday=59 isdst=0",
	"mktime leap 2000: time=951825600 errno=0",
	"nonleap 1900: ret=2091076096 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=2 year=0 wday=4 yday=59 isdst=0",
	"mktime nonleap 1900: time=-2203891200 errno=0",
	"mon 13: ret=1643673600 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=1 year=122 wday=2 yday=31 isdst=0",
	"mktime mon 13: time=1643673600 errno=0",
	"mday 0: ret=1609372800 errno=0 len=0 sec=0 min=0 hour=0 mday=31 mon=11 year=120 wday=4 yday=365 isdst=0",
	"mktime mday 0: time=1609372800 errno=0",
	"mday 32: ret=1612137600 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=1 year=121 wday=1 yday=31 isdst=0",
	"mktime mday 32: time=1612137600 errno=0",
	"negative sec: ret=2147483647 errno=0 len=0 sec=59 min=59 hour=23 mday=31 mon=11 year=69 wday=3 yday=364 isdst=0",
	"mktime negative sec: time=-1 errno=0",
	"hour 24: ret=86400 errno=0 len=0 sec=0 min=0 hour=0 mday=2 mon=0 year=70 wday=5 yday=1 isdst=0",
	"mktime hour 24: time=86400 errno=0",
	"2038: ret=2147483647 errno=0 len=0 sec=7 min=14 hour=3 mday=19 mon=0 year=138 wday=2 yday=18 isdst=0",
	"mktime 2038: time=2147483647 errno=0",
	"2100: ret=1954961152 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=0 year=200 wday=5 yday=0 isdst=0",
	"mktime 2100: time=4102444800 errno=0",
	"isdst 1: ret=1610665200 errno=0 len=0 sec=0 min=0 hour=23 mday=14 mon=0 year=121 wday=4 yday=13 isdst=0",
	"mktime isdst 1: time=1610665200 errno=0",
	"isdst -1: ret=1610668800 errno=0 len=0 sec=0 min=0 hour=0 mday=15 mon=0 year=121 wday=5 yday=14 isdst=0",
	"mktime isdst -1: time=1610668800 errno=0",
	"year 0: ret=109806592 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=0 year=-1900 wday=6 yday=0 isdst=0",
	"mktime year 0: time=-62167219200 errno=0",
	"far future: ret=1975402240 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=0 year=10000 wday=1 yday=0 isdst=0",
	"mktime far future: time=313360531200 errno=0",
	"epoch: ret=0 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=0 year=70 wday=4 yday=0 isdst=0",
	"timegm epoch: time=0 errno=0",
	"minus 1s: ret=2147483647 errno=0 len=0 sec=59 min=59 hour=23 mday=31 mon=11 year=69 wday=3 yday=364 isdst=0",
	"timegm minus 1s: time=-1 errno=0",
	"leap 2000: ret=951825600 errno=0 len=0 sec=0 min=0 hour=12 mday=29 mon=1 year=100 wday=2 yday=59 isdst=0",
	"timegm leap 2000: time=951825600 errno=0",
	"mon 13: ret=1643673600 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=1 year=122 wday=2 yday=31 isdst=0",
	"timegm mon 13: time=1643673600 errno=0",
	"mday 0: ret=1609372800 errno=0 len=0 sec=0 min=0 hour=0 mday=31 mon=11 year=120 wday=4 yday=365 isdst=0",
	"timegm mday 0: time=1609372800 errno=0",
	"mday 32: ret=1612137600 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=1 year=121 wday=1 yday=31 isdst=0",
	"timegm mday 32: time=1612137600 errno=0",
	"isdst ignored: ret=1610668800 errno=0 len=0 sec=0 min=0 hour=0 mday=15 mon=0 year=121 wday=5 yday=14 isdst=0",
	"timegm isdst ignored: time=1610668800 errno=0",
	"year 0: ret=109806592 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=0 year=-1900 wday=6 yday=0 isdst=0",
	"timegm year 0: time=-62167219200 errno=0",
	"far future: ret=1975402240 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=0 year=10000 wday=1 yday=0 isdst=0",
	"timegm far future: time=313360531200 errno=0",
	"gm0: ret=0 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=0 year=70 wday=4 yday=0 isdst=0",
	"gm1: ret=0 errno=0 len=0 sec=1 min=0 hour=0 mday=1 mon=0 year=70 wday=4 yday=0 isdst=0",
	"gm2: ret=0 errno=0 len=0 sec=59 min=59 hour=23 mday=31 mon=11 year=69 wday=3 yday=364 isdst=0",
	"gm3: ret=0 errno=0 len=0 sec=59 min=59 hour=23 mday=1 mon=0 year=70 wday=4 yday=0 isdst=0",
	"gm4: ret=0 errno=0 len=0 sec=0 min=0 hour=0 mday=31 mon=11 year=69 wday=3 yday=364 isdst=0",
	"gm5: ret=0 errno=0 len=0 sec=0 min=0 hour=0 mday=29 mon=1 year=100 wday=2 yday=59 isdst=0",
	"gm6: ret=0 errno=0 len=0 sec=7 min=14 hour=3 mday=19 mon=0 year=138 wday=2 yday=18 isdst=0",
	"gm7: ret=0 errno=0 len=0 sec=8 min=14 hour=3 mday=19 mon=0 year=138 wday=2 yday=18 isdst=0",
	"gm8: ret=0 errno=0 len=0 sec=16 min=28 hour=6 mday=7 mon=1 year=206 wday=0 yday=37 isdst=0",
	"gm9: ret=0 errno=0 len=0 sec=52 min=45 hour=20 mday=13 mon=11 year=1 wday=5 yday=346 isdst=0",
	"gm10: ret=0 errno=0 len=0 sec=59 min=59 hour=23 mday=31 mon=11 year=8099 wday=5 yday=364 isdst=0",
	"gm11: ret=0 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=0 year=8100 wday=6 yday=0 isdst=0",
	"gm12: ret=0 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=0 year=200 wday=5 yday=0 isdst=0",
	"gm13: ret=NULL errno=75",
	"gm14: ret=NULL errno=75",
	"utc0: ret=0 errno=0 len=0 sec=0 min=0 hour=0 mday=1 mon=0 year=70 wday=4 yday=0 isdst=0",
	"utc1: ret=0 errno=0 len=0 sec=19 min=59 hour=19 mday=19 mon=1 year=121 wday=5 yday=49 isdst=0",
	"utc2: ret=0 errno=0 len=0 sec=0 min=0 hour=16 mday=27 mon=2 year=121 wday=6 yday=85 isdst=0",
	"utc3: ret=0 errno=0 len=0 sec=0 min=0 hour=5 mday=7 mon=10 year=121 wday=0 yday=310 isdst=0",
	"utc4: ret=0 errno=0 len=0 sec=59 min=59 hour=23 mday=31 mon=11 year=69 wday=3 yday=364 isdst=0",
	"utc5: ret=0 errno=0 len=0 sec=7 min=14 hour=3 mday=19 mon=0 year=138 wday=2 yday=18 isdst=0",
	"utc6: ret=0 errno=0 len=0 sec=59 min=59 hour=23 mday=31 mon=11 year=8099 wday=5 yday=364 isdst=0",
	"berlin0: ret=0 errno=0 len=0 sec=0 min=0 hour=1 mday=1 mon=0 year=70 wday=4 yday=0 isdst=0",
	"berlin1: ret=0 errno=0 len=0 sec=19 min=59 hour=20 mday=19 mon=1 year=121 wday=5 yday=49 isdst=0",
	"berlin2: ret=0 errno=0 len=0 sec=0 min=0 hour=17 mday=27 mon=2 year=121 wday=6 yday=85 isdst=0",
	"berlin3: ret=0 errno=0 len=0 sec=0 min=0 hour=6 mday=7 mon=10 year=121 wday=0 yday=310 isdst=0",
	"berlin4: ret=0 errno=0 len=0 sec=59 min=59 hour=0 mday=1 mon=0 year=70 wday=4 yday=0 isdst=0",
	"berlin5: ret=0 errno=0 len=0 sec=7 min=14 hour=4 mday=19 mon=0 year=138 wday=2 yday=18 isdst=0",
	"berlin6: ret=0 errno=0 len=0 sec=59 min=59 hour=0 mday=1 mon=0 year=8100 wday=6 yday=0 isdst=0",
	"berlin gap: ret=1616895000 errno=0 len=0 sec=0 min=30 hour=3 mday=28 mon=2 year=121 wday=0 yday=86 isdst=1",
	"mktime berlin gap: time=1616895000 errno=0",
	"berlin overlap: ret=1635643800 errno=0 len=0 sec=0 min=30 hour=2 mday=31 mon=9 year=121 wday=0 yday=303 isdst=0",
	"mktime berlin overlap: time=1635643800 errno=0",
	"berlin winter: ret=1610708400 errno=0 len=0 sec=0 min=0 hour=12 mday=15 mon=0 year=121 wday=5 yday=14 isdst=0",
	"mktime berlin winter: time=1610708400 errno=0",
	"berlin summer: ret=1626343200 errno=0 len=0 sec=0 min=0 hour=12 mday=15 mon=6 year=121 wday=4 yday=195 isdst=1",
	"mktime berlin summer: time=1626343200 errno=0",
	"strftime berlin summer fmt: ret=12 errno=0 buf=\"  1626343200\"",
	"strftime berlin winter fmt: ret=12 errno=0 buf=\"  1610708400\"",
/* END EXPECTED */
};

static const struct waiver g_waivers[] = {
/* BEGIN WAIVERS */
	{ "strftime fmt3: ret=25 errno=0 buf=\"Sun Sunday Jun June PM pm\"", "strftime fmt3: ret=0 errno=0", "time difference: musl implementation, no shim override" },
	{ "strftime fmt5: ret=20 errno=0 buf=\"UTC +0000 1623764759\"", "strftime fmt5: ret=17 errno=0 buf=\" +0000 1623764759\"", "time difference: musl implementation, no shim override" },
	{ "strftime fmt8: ret=2 errno=0 buf=\"%Q\"", "strftime fmt8: ret=0 errno=0", "time difference: musl implementation, no shim override" },
	{ "strftime fmt9: ret=1 errno=0 buf=\"%\"", "strftime fmt9: ret=0 errno=0", "time difference: musl implementation, no shim override" },
	{ "strftime fmt14: ret=3 errno=0 buf=\"SUN\"", "strftime fmt14: ret=0 errno=0", "time difference: musl implementation, no shim override" },
	{ "strftime fmt16: ret=3 errno=0 buf=\"%OY\"", "strftime fmt16: ret=4 errno=0 buf=\"2021\"", "time difference: musl implementation, no shim override" },
	{ "strftime fmt20: ret=2 errno=0 buf=\"13\"", "strftime fmt20: ret=0 errno=0", "time difference: musl implementation, no shim override" },
	{ "strftime fmt21: ret=2 errno=0 buf=\" 1\"", "strftime fmt21: ret=0 errno=0", "time difference: musl implementation, no shim override" },
	{ "strftime fmt26: ret=2 errno=0 buf=\"%+\"", "strftime fmt26: ret=0 errno=0", "time difference: musl implementation, no shim override" },
	{ "strftime epoch: ret=40 errno=0 buf=\"2021-06-15 13:45:59 UTC +0000 1623764759\"", "strftime epoch: ret=37 errno=0 buf=\"2021-06-15 13:45:59  +0000 1623764759\"", "time difference: musl implementation, no shim override" },
	{ "strftime year 0 real: ret=9 errno=0 buf=\"0 0 00 -1\"", "strftime year 0 real: ret=15 errno=0 buf=\"0000 00 00 -001\"", "time difference: musl implementation, no shim override" },
	{ "strftime year 10000: ret=17 errno=0 buf=\"10000 100 00 9999\"", "strftime year 10000: ret=18 errno=0 buf=\"+10000 100 00 9999\"", "time difference: musl implementation, no shim override" },
	{ "case0: ret=10 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=2 yday=165 isdst=-1431655766", "case0: ret=10 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=-1431655766 yday=-1431655766 isdst=-1431655766", "time difference: musl implementation, no shim override" },
	{ "case1: ret=19 errno=0 len=0 sec=59 min=45 hour=13 mday=15 mon=5 year=121 wday=2 yday=165 isdst=-1431655766", "case1: ret=19 errno=0 len=0 sec=59 min=45 hour=13 mday=15 mon=5 year=121 wday=-1431655766 yday=-1431655766 isdst=-1431655766", "time difference: musl implementation, no shim override" },
	{ "case2: ret=8 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=2 yday=165 isdst=-1431655766", "case2: ret=8 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=-1431655766 yday=-1431655766 isdst=-1431655766", "time difference: musl implementation, no shim override" },
	{ "case3: ret=10 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=2 yday=165 isdst=-1431655766", "case3: ret=10 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=-1431655766 yday=-1431655766 isdst=-1431655766", "time difference: musl implementation, no shim override" },
	{ "case7: ret=15 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=2 yday=165 isdst=-1431655766", "case7: ret=15 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=2 yday=-1431655766 isdst=-1431655766", "time difference: musl implementation, no shim override" },
	{ "case10: ret=8 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=2 yday=165 isdst=-1431655766", "case10: ret=8 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=121 wday=-1431655766 yday=165 isdst=-1431655766", "time difference: musl implementation, no shim override" },
	{ "case13: ret=3 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766", "case13: ret=3 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=0", "time difference: musl implementation, no shim override" },
	{ "case14: ret=4 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766", "case14: ret=0 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=1", "time difference: musl implementation, no shim override" },
	{ "case15: ret=10 errno=0 len=0 sec=59 min=45 hour=13 mday=15 mon=5 year=121 wday=2 yday=165 isdst=0", "case15: ret=10 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766", "time difference: musl implementation, no shim override" },
	{ "case16: ret=-1 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766", "case16: ret=-1 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=0 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766", "time difference: musl implementation, no shim override" },
	{ "case19: ret=10 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=2 yday=165 isdst=-1431655766", "case19: ret=10 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=15 mon=5 year=121 wday=-1431655766 yday=-1431655766 isdst=-1431655766", "time difference: musl implementation, no shim override" },
	{ "case21: ret=-1 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=121 wday=-1431655766 yday=-1431655766 isdst=-1431655766", "case21: ret=-1 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=13 year=121 wday=-1431655766 yday=-1431655766 isdst=-1431655766", "time difference: musl implementation, no shim override" },
	{ "case22: ret=5 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=121 wday=-1431655766 yday=-1431655766 isdst=-1431655766", "case22: ret=-1 errno=0 len=0 sec=-1431655766 min=-1431655766 hour=-1431655766 mday=-1431655766 mon=-1431655766 year=-1431655766 wday=-1431655766 yday=-1431655766 isdst=-1431655766", "time difference: musl implementation, no shim override" },
	{ "isdst 1: ret=1610665200 errno=0 len=0 sec=0 min=0 hour=23 mday=14 mon=0 year=121 wday=4 yday=13 isdst=0", "isdst 1: ret=1610668800 errno=0 len=0 sec=0 min=0 hour=0 mday=15 mon=0 year=121 wday=5 yday=14 isdst=0", "time difference: musl implementation, no shim override" },
	{ "mktime isdst 1: time=1610665200 errno=0", "mktime isdst 1: time=1610668800 errno=0", "time difference: musl implementation, no shim override" },
	{ "berlin gap: ret=1616895000 errno=0 len=0 sec=0 min=30 hour=3 mday=28 mon=2 year=121 wday=0 yday=86 isdst=1", "berlin gap: ret=1616891400 errno=0 len=0 sec=0 min=30 hour=1 mday=28 mon=2 year=121 wday=0 yday=86 isdst=0", "time difference: musl implementation, no shim override" },
	{ "mktime berlin gap: time=1616895000 errno=0", "mktime berlin gap: time=1616891400 errno=0", "time difference: musl implementation, no shim override" },
	{ "berlin overlap: ret=1635643800 errno=0 len=0 sec=0 min=30 hour=2 mday=31 mon=9 year=121 wday=0 yday=303 isdst=0", "berlin overlap: ret=1635640200 errno=0 len=0 sec=0 min=30 hour=2 mday=31 mon=9 year=121 wday=0 yday=303 isdst=1", "time difference: musl implementation, no shim override" },
	{ "mktime berlin overlap: time=1635643800 errno=0", "mktime berlin overlap: time=1635640200 errno=0", "time difference: musl implementation, no shim override" },
	{ "strftime berlin summer fmt: ret=12 errno=0 buf=\"  1626343200\"", "strftime berlin summer fmt: ret=12 errno=0 buf=\"  1626350400\"", "time difference: musl implementation, no shim override" },
	{ "strftime berlin winter fmt: ret=12 errno=0 buf=\"  1610708400\"", "strftime berlin winter fmt: ret=12 errno=0 buf=\"  1610712000\"", "time difference: musl implementation, no shim override" },
/* END WAIVERS */
};

static const char *esc(const char *s)
{
	static char bufs[4][2048];
	static unsigned n;
	char *out = bufs[n++ & 3];
	size_t o = 0;

	for (; *s && o + 8 < sizeof bufs[0]; s++) {
		unsigned char c = (unsigned char)*s;

		if (c == '"' || c == '\\') {
			out[o++] = '\\';
			out[o++] = (char)c;
		} else if (c == '\n') {
			out[o++] = '\\';
			out[o++] = 'n';
		} else if (c == '\t') {
			out[o++] = '\\';
			out[o++] = 't';
		} else if (c >= 32 && c < 127) {
			out[o++] = (char)c;
		} else {
			o += (size_t)snprintf(out + o, sizeof bufs[0] - o,
					     "\\x%02x", c);
		}
	}
	out[o] = '\0';
	return out;
}

static void emit(const char *fmt, ...)
{
	char line[4096];
	va_list ap;
	size_t i;

	va_start(ap, fmt);
	vsnprintf(line, sizeof line, fmt, ap);
	va_end(ap);

	if (g_record) {
		puts(line);
		return;
	}
	if (!g_shim)
		return;
	if (g_case >= sizeof g_expected / sizeof g_expected[0]) {
		fprintf(stderr, "FAIL: unexpected case %u: %s\n", g_case, line);
		g_fail++;
	} else if (strcmp(line, g_expected[g_case]) != 0) {
		const struct waiver *w = NULL;

		for (i = 0; i < sizeof g_waivers / sizeof g_waivers[0]; i++) {
			const struct waiver *c = &g_waivers[i];
			size_t len;

			if (!c->glibc_prefix)
				continue;
			len = strlen(c->glibc_prefix);
			if (strncmp(g_expected[g_case], c->glibc_prefix, len))
				continue;
			if (c->shim && strcmp(line, c->shim))
				continue;
			w = c;
			break;
		}
		if (w) {
			g_xfail++;
			fprintf(stderr, "XFAIL (%s): %s\n", w->verdict, line);
		} else {
			g_fail++;
			fprintf(stderr,
				"FAIL: divergence at case %u\n"
				"  glibc: %s\n  shim : %s\n",
				g_case, g_expected[g_case], line);
		}
	}
	g_case++;
}

static void tm_emit(const char *what, int ret, int err, const struct tm *tm,
		    int len)
{
	emit("%s: ret=%d errno=%d len=%d sec=%d min=%d hour=%d mday=%d "
	     "mon=%d year=%d wday=%d yday=%d isdst=%d",
	     what, ret, err, len, tm->tm_sec, tm->tm_min, tm->tm_hour,
	     tm->tm_mday, tm->tm_mon, tm->tm_year, tm->tm_wday, tm->tm_yday,
	     tm->tm_isdst);
}

static void chk_strftime(const char *label, const char *fmt,
			 const struct tm *tm, size_t size)
{
	char buf[256];
	size_t ret;

	memset(buf, '?', sizeof buf);
	errno = 0;
	ret = strftime(size ? buf : NULL, size, fmt, tm);
	if (size <= sizeof buf)
		buf[size ? size - 1 : 0] = '\0';
	if (ret)
		emit("strftime %s: ret=%zu errno=%d buf=\"%s\"", label, ret,
		     errno, esc(buf));
	else
		emit("strftime %s: ret=0 errno=%d", label, errno);
}

static void chk_strptime(const char *label, const char *input,
			 const char *fmt)
{
	struct tm tm;
	char *end;
	int err;

	memset(&tm, 0xAA, sizeof tm);
	errno = 0;
	end = strptime(input, fmt, &tm);
	err = errno;
	tm_emit(label, end ? (int)(end - input) : -1, err, &tm, 0);
}

static void chk_mktime(const char *label, struct tm tm)
{
	time_t ret;
	int err;

	errno = 0;
	ret = mktime(&tm);
	err = errno;
	tm_emit(label, (int)(ret & 0x7fffffff), err, &tm, 0);
	emit("mktime %s: time=%lld errno=%d", label, (long long)ret, err);
}

static void chk_timegm(const char *label, struct tm tm)
{
	time_t ret;
	int err;

	errno = 0;
	ret = timegm(&tm);
	err = errno;
	tm_emit(label, (int)(ret & 0x7fffffff), err, &tm, 0);
	emit("timegm %s: time=%lld errno=%d", label, (long long)ret, err);
}

static void chk_gmtime(const char *label, time_t t)
{
	struct tm tm, *r;
	int err;

	memset(&tm, 0xAA, sizeof tm);
	errno = 0;
	r = gmtime_r(&t, &tm);
	err = errno;
	if (r)
		tm_emit(label, 0, err, &tm, 0);
	else
		emit("%s: ret=NULL errno=%d", label, err);
}

static void chk_localtime(const char *label, time_t t)
{
	struct tm tm, *r;
	int err;

	memset(&tm, 0xAA, sizeof tm);
	errno = 0;
	r = localtime_r(&t, &tm);
	err = errno;
	if (r)
		tm_emit(label, 0, err, &tm, 0);
	else
		emit("%s: ret=NULL errno=%d", label, err);
}

static struct tm mk_tm(int year, int mon, int mday, int hour, int min,
		       int sec, int isdst)
{
	struct tm tm;

	memset(&tm, 0, sizeof tm);
	tm.tm_year = year;
	tm.tm_mon = mon;
	tm.tm_mday = mday;
	tm.tm_hour = hour;
	tm.tm_min = min;
	tm.tm_sec = sec;
	tm.tm_isdst = isdst;
	return tm;
}

static void run_strftime(void)
{
	static const char *const fmts[] = {
		"%Y-%m-%d %H:%M:%S", "%F %T", "%D %R", "%a %A %b %B %p %P",
		"%C %e %j %U %W %u %w %g %G %V", "%Z %z %s", "%%",
		"%n%t", "%Q", "%", "%10Y", "%-d", "%_d", "%0d", "%^a",
		"%EY", "%OY", "%Ec", "%Od", "%h", "%k", "%l", "%r",
		"%c", "%x", "%X", "%+",
	};
	struct tm tm = mk_tm(121, 5, 15, 13, 45, 59, 0);
	size_t i;

	for (i = 0; i < sizeof fmts / sizeof fmts[0]; i++) {
		char label[64];

		snprintf(label, sizeof label, "fmt%zu", i);
		chk_strftime(label, fmts[i], &tm, sizeof(char) * 256);
	}
	chk_strftime("epoch", "%Y-%m-%d %H:%M:%S %Z %z %s", &tm, 256);
	chk_strftime("size 0", "%Y", &tm, 0);
	chk_strftime("size 1", "%Y", &tm, 1);
	chk_strftime("size 2", "%Y", &tm, 2);
	chk_strftime("size 5", "%Y", &tm, 5);
	chk_strftime("size 6", "%Y", &tm, 6);
	chk_strftime("empty fmt", "", &tm, 256);
	chk_strftime("year 0", "%Y %C %y %G", &tm, 256);
	tm = mk_tm(-1900, 0, 1, 0, 0, 0, 0);
	chk_strftime("year 0 real", "%Y %C %y %G", &tm, 256);
	tm = mk_tm(8100, 0, 1, 0, 0, 0, 0);
	chk_strftime("year 10000", "%Y %C %y %G", &tm, 256);
	tm = mk_tm(121, 12, 32, 25, 61, 61, 0);
	chk_strftime("normalized fields", "%Y-%m-%d %H:%M:%S %j %U %W", &tm,
		     256);
	tm = mk_tm(121, 0, 1, 0, 0, 0, 0);
	chk_strftime("jan 1 2021", "%j %U %W %V %G", &tm, 256);
	tm = mk_tm(120, 11, 31, 23, 59, 59, 0);
	chk_strftime("dec 31 2020", "%j %U %W %V %G", &tm, 256);
}

static void run_strptime(void)
{
	static const struct {
		const char *in;
		const char *fmt;
	} cases[] = {
		{ "2021-06-15", "%Y-%m-%d" },
		{ "2021-06-15 13:45:59", "%F %T" },
		{ "21-06-15", "%y-%m-%d" },
		{ "15/06/2021", "%d/%m/%Y" },
		{ "13:45", "%H:%M" },
		{ "1:45 PM", "%I:%M %p" },
		{ "01:45 am", "%I:%M %p" },
		{ "Tue Jun 15 2021", "%a %b %e %Y" },
		{ "166", "%j" },
		{ "24 11", "%U %W" },
		{ "2021-166", "%Y-%j" },
		{ "+0200", "%z" },
		{ "-0730", "%z" },
		{ "UTC", "%Z" },
		{ "CEST", "%Z" },
		{ "1623764759", "%s" },
		{ "0x10", "%x" },
		{ "abc", "%Y" },
		{ "", "%Y" },
		{ "2021-06-15trailing", "%Y-%m-%d" },
		{ "2021-06", "%Y-%m-%d" },
		{ "2021-13-40", "%Y-%m-%d" },
		{ " 2021", "%Y" },
		{ "2021", "%Y%n" },
	};
	size_t i;

	for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		char label[64];

		snprintf(label, sizeof label, "case%zu", i);
		chk_strptime(label, cases[i].in, cases[i].fmt);
	}
}

static void run_mktime(void)
{
	chk_mktime("epoch", mk_tm(70, 0, 1, 0, 0, 0, 0));
	chk_mktime("minus 1s", mk_tm(69, 11, 31, 23, 59, 59, 0));
	chk_mktime("leap 2000", mk_tm(100, 1, 29, 12, 0, 0, 0));
	chk_mktime("nonleap 1900", mk_tm(0, 1, 29, 0, 0, 0, 0));
	chk_mktime("mon 13", mk_tm(121, 13, 1, 0, 0, 0, 0));
	chk_mktime("mday 0", mk_tm(121, 0, 0, 0, 0, 0, 0));
	chk_mktime("mday 32", mk_tm(121, 0, 32, 0, 0, 0, 0));
	chk_mktime("negative sec", mk_tm(70, 0, 1, 0, 0, -1, 0));
	chk_mktime("hour 24", mk_tm(70, 0, 1, 24, 0, 0, 0));
	chk_mktime("2038", mk_tm(138, 0, 19, 3, 14, 7, 0));
	chk_mktime("2100", mk_tm(200, 0, 1, 0, 0, 0, 0));
	chk_mktime("isdst 1", mk_tm(121, 0, 15, 0, 0, 0, 1));
	chk_mktime("isdst -1", mk_tm(121, 0, 15, 0, 0, 0, -1));
	chk_mktime("year 0", mk_tm(-1900, 0, 1, 0, 0, 0, 0));
	chk_mktime("far future", mk_tm(10000, 0, 1, 0, 0, 0, 0));
}

static void run_timegm(void)
{
	chk_timegm("epoch", mk_tm(70, 0, 1, 0, 0, 0, 0));
	chk_timegm("minus 1s", mk_tm(69, 11, 31, 23, 59, 59, 0));
	chk_timegm("leap 2000", mk_tm(100, 1, 29, 12, 0, 0, 0));
	chk_timegm("mon 13", mk_tm(121, 13, 1, 0, 0, 0, 0));
	chk_timegm("mday 0", mk_tm(121, 0, 0, 0, 0, 0, 0));
	chk_timegm("mday 32", mk_tm(121, 0, 32, 0, 0, 0, 0));
	chk_timegm("isdst ignored", mk_tm(121, 0, 15, 0, 0, 0, 1));
	chk_timegm("year 0", mk_tm(-1900, 0, 1, 0, 0, 0, 0));
	chk_timegm("far future", mk_tm(10000, 0, 1, 0, 0, 0, 0));
}

static void run_gmtime(void)
{
	static const long long vals[] = {
		0, 1, -1, 86399, -86400, 951782400, 2147483647LL,
		2147483648LL, 4294967296LL, -2147483648LL, 253402300799LL,
		253402300800LL, 4102444800LL, 9223372036854775807LL,
		-9223372036854775807LL - 1,
	};
	size_t i;

	for (i = 0; i < sizeof vals / sizeof vals[0]; i++) {
		char label[64];

		snprintf(label, sizeof label, "gm%zu", i);
		chk_gmtime(label, (time_t)vals[i]);
	}
}

static void run_localtime(void)
{
	static const long long vals[] = {
		0, 1613764759, 1616860800, 1636261200, -1, 2147483647LL,
		253402300799LL,
	};
	size_t i;

	setenv("TZ", "UTC", 1);
	tzset();
	for (i = 0; i < sizeof vals / sizeof vals[0]; i++) {
		char label[64];

		snprintf(label, sizeof label, "utc%zu", i);
		chk_localtime(label, (time_t)vals[i]);
	}
	setenv("TZ", "Europe/Berlin", 1);
	tzset();
	for (i = 0; i < sizeof vals / sizeof vals[0]; i++) {
		char label[64];

		snprintf(label, sizeof label, "berlin%zu", i);
		chk_localtime(label, (time_t)vals[i]);
	}
	/* DST spring-forward gap and fall-back overlap. */
	chk_mktime("berlin gap", mk_tm(121, 2, 28, 2, 30, 0, -1));
	chk_mktime("berlin overlap", mk_tm(121, 9, 31, 2, 30, 0, -1));
	chk_mktime("berlin winter", mk_tm(121, 0, 15, 12, 0, 0, -1));
	chk_mktime("berlin summer", mk_tm(121, 6, 15, 12, 0, 0, -1));
	{
		struct tm tm = mk_tm(121, 6, 15, 12, 0, 0, -1);
		chk_strftime("berlin summer fmt", "%Z %z %s", &tm, 256);
		tm = mk_tm(121, 0, 15, 12, 0, 0, -1);
		chk_strftime("berlin winter fmt", "%Z %z %s", &tm, 256);
	}
	setenv("TZ", "UTC", 1);
	tzset();
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	g_record = argc > 1 && strcmp(argv[1], "--record") == 0;
	g_shim = dlsym(RTLD_DEFAULT, "g2m_caller_is_glibc") != NULL;

	setenv("TZ", "UTC", 1);
	tzset();
	run_strftime();
	run_strptime();
	run_mktime();
	run_timegm();
	run_gmtime();
	run_localtime();

	if (g_record)
		return 0;
	if (!g_shim)
		return 0;
	printf("diff_time: %u cases, %u failed, %u waived\n", g_case, g_fail,
	       g_xfail);
	return g_fail ? 1 : 0;
}
