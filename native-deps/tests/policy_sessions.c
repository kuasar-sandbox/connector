// SPDX-License-Identifier: Apache-2.0
// Exercise the patched inline helpers against VPP's real pool and bihash.
// The fixture supplies only the external static-map and checksum hooks.
#include <assert.h>
#include <nat/nat44-ed/nat44_ed_inlines.h>
#include <stdio.h>
#include <vppinfra/bihash_template.c>

snat_main_t snat_main;
vlib_global_main_t vlib_global_main;
static unsigned probes, releases[2];
snat_static_mapping_t *nat44_ed_sm_o2i_lookup(snat_main_t *sm,
                                              ip4_address_t addr, u16 port,
                                              u32 fib_index, u8 proto) {
  ++probes;
  return NULL;
}
void nat_6t_l3_l4_csum_calc(nat_6t_flow_t *f) {}
static void release(u64 cookie, u8 committed) {
  assert(cookie == 42);
  releases[committed]++;
}
nat44_ed_policy_hooks_t nat44_ed_policy_hooks = {.release = release};
static snat_main_t *sm = &snat_main;

static snat_session_t *session(u32 worker, u8 proto) {
  snat_main_per_thread_data_t *tsm = &sm->per_thread_data[worker];
  snat_session_t *s;
  dlist_elt_t *lru;
  pool_get_zero(tsm->sessions, s);
  pool_get_zero(tsm->lru_pool, lru);
  s->lru_index = lru - tsm->lru_pool;
  s->thread_index = worker;
  s->policy_managed = 1;
  s->policy_cookie = 42;
  s->o2i.match = (nat_6t_t){
      .saddr.as_u32 = 1, .daddr.as_u32 = 2, .fib_index = 3, .proto = proto};
  s->i2o.match = (nat_6t_t){.saddr.as_u32 = 4,
                            .daddr.as_u32 = 1,
                            .fib_index = 10 + worker,
                            .proto = proto};
  if (proto == IP_PROTOCOL_UDP) {
    s->o2i.match.sport = clib_host_to_net_u16(18080);
    s->o2i.match.dport = clib_host_to_net_u16(40001);
    s->i2o.match.sport = clib_host_to_net_u16(31000);
    s->i2o.match.dport = clib_host_to_net_u16(18080);
  }
  return s;
}
static snat_session_t *lookup(nat_6t_flow_t *flow, u32 worker, int reverse) {
  clib_bihash_kv_16_8_t k, v;
  nat_6t_flow_to_ed_k(&k, flow);
  if (clib_bihash_search_16_8(&sm->flow_hash, &k, &v))
    return NULL;
  snat_main_per_thread_data_t *tsm = &sm->per_thread_data[worker];
  if (reverse)
    return nat_ed_return_owner(tsm, worker, &k, &v);
  assert(ed_value_get_thread_index(&v) == worker);
  return pool_elt_at_index(tsm->sessions, ed_value_get_session_index(&v));
}
static void interleave(u8 proto, int from_lru) {
  u32 before = releases[1], rollback = releases[0];
  snat_session_t *a = session(1, proto), *b = session(2, proto);
  assert(!nat_ed_ses_o2i_flow_hash_add_del(sm, 1, a, 1));
  assert(!lookup(&a->o2i, 1, 1));
  assert(!nat_ed_ses_i2o_flow_hash_add_del(sm, 1, a, 1));
  a->policy_committed = 1;
  assert(nat_ed_ses_o2i_flow_hash_add_del(sm, 2, b, 1));
  assert(!b->o2i_published);
  nat_ed_session_delete(sm, b, 2, 0);
  assert(lookup(&a->o2i, 1, 1) == a);

  b = session(2, proto);
  nat_6t_t orig = b->i2o.match;
  b->i2o.match = a->i2o.match;
  b->o2i.match.saddr.as_u32++;
  assert(!nat_ed_ses_o2i_flow_hash_add_del(sm, 2, b, 1));
  assert(nat_ed_ses_i2o_flow_hash_add_del(sm, 2, b, 1));
  nat_ed_session_delete(sm, b, 2, 0);
  assert(lookup(&a->i2o, 1, 0) == a);
  assert(releases[0] == rollback + 2);
  b = session(2, proto);
  b->i2o.match = orig;
  // Pause timeout/LRU disposal after free_session_data removed both keys.
  assert(!nat_ed_ses_i2o_flow_hash_add_del(sm, 1, a, 0));
  assert(!nat_ed_ses_o2i_flow_hash_add_del(sm, 1, a, 0));
  assert(!nat_ed_ses_o2i_flow_hash_add_del(sm, 2, b, 1));
  assert(!nat_ed_ses_i2o_flow_hash_add_del(sm, 2, b, 1));
  b->policy_committed = 1;
  assert(!lookup(&a->o2i, 1, 1)); // queued for worker 1, now belongs to 2
  snat_main_per_thread_data_t *tsm = &sm->per_thread_data[1];
  dlist_elt_t *head;
  pool_get_zero(tsm->lru_pool, head);
  u32 hi = head - tsm->lru_pool;
  clib_dlist_init(tsm->lru_pool, hi);
  clib_dlist_addtail(tsm->lru_pool, hi, a->lru_index);
  if (from_lru)
    assert(clib_dlist_remove_head(tsm->lru_pool, hi) == a->lru_index);
  nat_ed_session_delete(sm, a, 1, !from_lru);
  pool_put_index(tsm->lru_pool, hi);
  assert(releases[1] == before + 1);
  assert(lookup(&b->o2i, 2, 1) == b && lookup(&b->i2o, 2, 0) == b);
  nat_ed_session_delete(sm, b, 2, 0);
  assert(releases[1] == before + 2);
}

static void fill(u32 n, u32 workers) {
  ip4_address_t address = {.as_u32 = 2}, out;
  u16 *ports = 0;
  for (u32 i = 0; i < n; i++)
    vec_add1(ports, (u16)(16000 + 2 * i));
  nat44_ed_policy_decision_t d = {.ports = ports,
                                  .port_count = n,
                                  .address_count = 1,
                                  .addresses = &address};
  sm->num_workers = workers;
  vec_reset_length(sm->workers);
  vec_validate(sm->workers, workers - 1);
  u32 accepted = 0, max_probes = 0, limited = 0;
  probes = 0;
  for (u32 i = 0; i < 2 * n; i++) {
    u32 worker = 1 + i % workers, prev = probes;
    snat_session_t *s = session(worker, IP_PROTOCOL_UDP);
    u16 hint = clib_host_to_net_u16(31001);
    int result = nat_ed_alloc_shared(sm, &d, IP_PROTOCOL_UDP, worker,
                                     worker - 1, s, &out, &hint);
    u32 cost = probes - prev;
    assert(cost <= 128);
    max_probes = clib_max(max_probes, cost);
    if (result) {
      nat_ed_session_delete(sm, s, worker, 0);
      if (result == 2) {
        limited++;
        continue;
      }
      assert(accepted == n && n <= 128);
      break;
    }
    u16 port = clib_net_to_host_u16(hint);
    assert(port >= 16000 && port < 16000 + 2 * n && !(port % 2));
    if (++accepted == n && n > 128)
      break;
  }
  printf("workers=%u capacity=%u used=%u probes=%u max=%u limited=%u\n",
         workers, n, accepted, probes, max_probes, limited);
  assert(accepted == n);
  for (u32 w = 1; w <= workers; w++) {
    snat_session_t *s;
    pool_foreach(s, sm->per_thread_data[w].sessions) {
      assert(!nat_ed_ses_o2i_flow_hash_add_del(sm, w, s, 0));
    }
    pool_free(sm->per_thread_data[w].sessions);
    pool_free(sm->per_thread_data[w].lru_pool);
  }
  vec_free(ports);
}
int main(void) {
  clib_mem_init(0, 128ULL << 20);
  clib_bihash_init_16_8(&sm->flow_hash, "policy-test", 4096, 16 << 20);
  vec_validate(sm->per_thread_data, 8);
  vec_validate(sm->total_sessions.counters, 8);
  for (int w = 1; w <= 8; w++)
    vec_validate(sm->total_sessions.counters[w], 0);
  for (int lru = 0; lru < 2; lru++) {
    interleave(IP_PROTOCOL_UDP, lru);
    interleave(47, lru);
  }
  for (int w = 1; w <= 8; w *= 2) {
    fill(7, w);
    fill(10000, w);
  }
  clib_bihash_free_16_8(&sm->flow_hash);
  return 0;
}
