# Counter-lifetime evidence: Linux v6.18 source (read 2026-12-12)

The NAS runs 6.18.65 (stable). These lines come from mainline v6.18. Before relying on them, re-check against the exact stable tree.

- **r8169** (`drivers/net/ethernet/realtek/r8169_main.c`)
  - `rtl8169_get_stats64()` (line ~4929) returns `netdev_stats_to_stats64(&dev->stats)` + `dev_fetch_sw_netstats(stats, dev->tstats)` for rx/tx bytes.
  - TX adds via `dev_sw_netstats_tx_add` (~4562); RX adds via `dev_sw_netstats_rx_add` (~4674).
  - `pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS` (~5536).
  - Only the *error* tally counters use hardware offsets (`tc_offset`). The byte counters are per-netdev software counters: the core allocates them with the netdev and frees them at unregister. The driver has no code path that zeroes them while the netdev lives, so link down/up does not reset them.
- **veth** (`drivers/net/veth.c`)
  - `veth_get_stats64()` (~447) uses its own `tstats` plus the peer's `tstats`.
  - `NETDEV_PCPU_STAT_TSTATS` (~1751).
  - Both ends of the pair are destroyed together.
- **ifindex** (`net/core/dev.c`, `dev_index_reserve()` ~10660)
  - Indexes are allocated with `xa_alloc_cyclic(..., xa_limit_31b, &net->ifindex)` **per network namespace**. An index is not reused within a netns until 2^31 allocations have passed.
  - A container's own netns starts a fresh counter, so the **container-side** ifindex is reused across restarts. The epoch token must therefore use the **host-side** veth peer (host netns) + boot_id.

**Conclusion:** the token (boot_id, host netns, ifindex) identifies one netdev incarnation, and that netdev's byte counters cannot reset while it lives. This is the `lifetime_contract` for NIC and host-side veth series. It does **not** cover qBit counters, which need their own contract (experiment E.4).
