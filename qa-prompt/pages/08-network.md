# Network Map (C-PNET)

Views: `src/app/views/network/`.

| ID | Check | Steps | Expected |
|---|---|---|---|
| C-PNET-01 | Zones and hosts | group hosts by /24 (and domains) | counts and membership match |
| C-PNET-02 | Node size and colour | per host | follows finding count and worst severity; legend matches |
| C-PNET-03 | Zone and port filters, reset | each | map, labels and node panel agree |
| C-PNET-04 | Node panel | click each node | that host's findings, score, team; "Show all N" is N |
| C-PNET-05 | Open host triage | click | host drawer for that host |
| C-PNET-06 | Zoom, pan, reset, labels | mouse, buttons, keyboard | works; reset enabled only after a change |
| C-PNET-07 | Non-IP hosts | IPv6, domains, container images, file paths | placed sensibly, labels not overlapping |
| C-PNET-08 | Many hosts **[hand]** | `multi` and lab data | readable; no freeze; names not clipped |
| C-PNET-09 | 390 px and screen reader | | usable list or panel; nodes named |
| C-PNET-10 | Export **[hand]** | | picture or CSV of the topology: note if absent |
| C-PNET-11 | Large-data mode | | available, or a plain notice |
| C-PNET-12 | Host labels | open the map and let it settle, with a few hosts and with many | every address can be read; no label prints over another |
