"""Verify the MT7996 host TX token snapshot format without reading hardware."""
from pathlib import Path
import argparse
import os
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='mt76 after patch 439')
args = parser.parse_args()
src = (args.source/'mt7996/debugfs.c').read_text(encoding='utf8')
assert 'debugfs_create_file("tx_tokens", 0400, dir, dev, &mt7996_tx_tokens_fops);' in src
assert 'DEFINE_SHOW_ATTRIBUTE(mt7996_tx_tokens);' in src
start = src.index('static int\nmt7996_tx_tokens_show(')
snippet = src[start:src.index('\n}', start)+2]
harness=r'''#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
typedef uint32_t u32;
struct mt7996_dev {struct {uint16_t token_count,token_size; int token_lock;} mt76;};
struct seq_file {struct mt7996_dev *private; char str[128];};
static struct mt7996_dev d;
static uint16_t limit, used;
static void spin_lock_bh(int *l) {
 assert(l==&d.mt76.token_lock && !*l);
 *l=1;
 d.mt76.token_size=limit;
 d.mt76.token_count=used;
}
static void spin_unlock_bh(int *l) {
 assert(l==&d.mt76.token_lock && *l==1);
 *l=0;
 /* Detect values read outside the critical section. */
 d.mt76.token_size=~limit;
 d.mt76.token_count=~used;
}
static void seq_printf(struct seq_file *s, const char *fmt, ...) __attribute__((format(printf,2,3)));
static void seq_printf(struct seq_file *s, const char *fmt, ...) {
 assert(s->private->mt76.token_lock==0);
 va_list ap;
 va_start(ap,fmt);
 int n=vsnprintf(s->str+strlen(s->str),sizeof(s->str)-strlen(s->str),fmt,ap);
 assert(n>0 && (size_t)n<sizeof(s->str));
 va_end(ap);
}
''' + snippet + r'''
int main(void) {
 struct seq_file s={.private=&d};
 unsigned limits[]={0,1024,16384,65535};
 unsigned cases=0;
 for(unsigned i=0;i<4;i++) for(unsigned n=0;n<65536;n++) {
  limit=limits[i]; used=n; s.str[0]=0;
  d.mt76.token_size=~limit; d.mt76.token_count=~used;
  assert(mt7996_tx_tokens_show(&s,NULL)==0);
  char exp[128];
  sprintf(exp,"host_tokens=%u\nhost_used=%u\n",limits[i],n);
  assert(!strcmp(s.str,exp) && d.mt76.token_lock==0);
  cases++;
 }
 printf("PASS %u host token snapshots under token_lock\n",cases);
}
'''

with tempfile.TemporaryDirectory() as temp:
    d = Path(temp)
    (d / "test.c").write_text(harness, encoding="utf8")
    subprocess.run([os.getenv("CC", "cc"), "-std=gnu11", "-O2", "-Wall",
                    "-Wextra", "-Wno-unused-parameter", "-Werror",
                    "test.c", "-o", "test"], cwd=d, check=True)
    subprocess.run([str(d / "test")], check=True)
