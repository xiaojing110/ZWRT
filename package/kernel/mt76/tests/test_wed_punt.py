"""Exercise direct WED RX polling and DMA callback lifetime in patched mt76."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path, help='patched mt76 source tree')
source = parser.parse_args().source


def function(file, signature):
    text = (source / file).read_text(encoding='utf8')
    start = text.index(signature)
    return text[start:text.index('\n}', start) + 2]


poll = function('wed.c', 'static int mt76_wed_punt_napi_poll(')
harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint32_t u32;
enum mt76_rxq_id { MT_RXQ_MAIN, MT_RXQ_BAND1 };
struct sk_buff { unsigned char cb[48]; };
struct napi_struct { enum { IDLE, POLLING, MISSED, REPOLL } state; };
struct mt76_dev {
    struct napi_struct wed_punt_napi;
    struct sk_buff *wed_punt_q[2];
    struct driver {
        void (*rx_skb)(struct mt76_dev *, enum mt76_rxq_id, struct sk_buff *, u32 *);
    } *drv;
};
#define container_of(p,t,m) ((t *)((char *)(p) - offsetof(t,m)))
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define mt76_rx_poll_complete(d,q,n) ((void)0)
#define skb_queue_empty(q) (!*(q))
static struct sk_buff *skb_dequeue(struct sk_buff **q) {
    struct sk_buff *skb = *q;
    *q = NULL;
    return skb;
}
/* An enqueue during polling only sets MISSED. Completion must requeue NAPI. */
static void napi_schedule(struct napi_struct *n) {
    n->state = n->state == IDLE ? REPOLL : MISSED;
}
static bool napi_complete_done(struct napi_struct *n, int done) {
    assert(done >= 0 && (n->state == POLLING || n->state == MISSED));
    n->state = n->state == MISSED ? REPOLL : IDLE;
    return n->state == IDLE;
}
static struct sk_buff packets[2];
static bool inject;
static int seen[2];
static void receive(struct mt76_dev *d, enum mt76_rxq_id q, struct sk_buff *s, u32 *info) {
    assert(s == &packets[q] && !*info);
    seen[q]++;
    if (inject && q == MT_RXQ_BAND1) {
        assert(skb_queue_empty(&d->wed_punt_q[0]));
        d->wed_punt_q[0] = &packets[0];
        napi_schedule(&d->wed_punt_napi);
    }
}
''' + poll + r'''
int main(void) {
    struct driver drv = { .rx_skb = receive };
    struct mt76_dev dev = { .drv = &drv, .wed_punt_q = {&packets[0], &packets[1]} };
    struct napi_struct *n = &dev.wed_punt_napi;
    n->state = POLLING;
    assert(mt76_wed_punt_napi_poll(n, 0) == 0 && n->state == POLLING);
    assert(mt76_wed_punt_napi_poll(n, 1) == 1 && n->state == POLLING);
    assert(seen[0] == 1 && seen[1] == 0);
    assert(mt76_wed_punt_napi_poll(n, 8) == 1 && n->state == IDLE);
    assert(seen[1] == 1);

    /* Band 0 has already been drained when band 1 causes a new arrival. */
    inject = true;
    dev.wed_punt_q[1] = &packets[1];
    n->state = POLLING;
    assert(mt76_wed_punt_napi_poll(n, 8) == 1);
    assert(n->state == REPOLL);
    n->state = POLLING;
    assert(mt76_wed_punt_napi_poll(n, 8) == 1 && n->state == IDLE);
    assert(seen[0] == 2 && seen[1] == 2);
    puts("PASS WED RX: zero budget, exact budget, normal drain and cross-band reschedule");
}
'''

with tempfile.TemporaryDirectory() as temp:
    path = Path(temp)
    (path / 'test.c').write_text(harness, encoding='utf8')
    subprocess.run([os.getenv('CC', 'cc'), '-std=gnu11', '-O2', '-Wall', '-Wextra',
                    '-Werror', 'test.c', '-o', 'test'], cwd=path, check=True)
    subprocess.run([str(path / 'test')], check=True)

# MT7996 allocates secondary PHY queues after registering device-wide callbacks.
cleanup = 'mt76_wed_punt_cleanup(dev);'
assert 'mt76_wed_punt_init(dev, dev->q_rx[i].wed);' in function('dma.c', 'mt76_dma_init(struct mt76_dev *dev,')
assert cleanup not in function('dma.c', 'mt76_dma_alloc_queue(struct mt76_dev *dev,')
assert cleanup in function('dma.c', 'void mt76_dma_cleanup(struct mt76_dev *dev)')
print('PASS WED RX: DMA queue allocation preserves callbacks until teardown')
