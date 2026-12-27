# ggrt docs

Published at https://ggrt.roggnet.com/docs/ from each release. The site
itself is in [roggnet/website-ggrt](https://github.com/roggnet/website-ggrt).

- [ggrt](ggrt/_index.md): [getting started](ggrt/getting-started.md),
  [installation](ggrt/installation.md),
  [design](ggrt/design.md),
  [configuration](ggrt/configuration.md), [ggsh](ggrt/ggsh.md),
  [gRPC API](ggrt/grpc.md),
  [metrics](ggrt/metrics.md), [embed in Rust](ggrt/library.md).
- [BGP](bgp/_index.md): [design](bgp/design.md),
  [configuration](bgp/configuration.md), [policy](bgp/policy.md),
  [peer sessions](bgp/sessions.md), [next hop](bgp/next-hop.md),
  [ADD-PATH](bgp/add-path.md), [graceful restart](bgp/graceful-restart.md),
  [RPKI](bgp/rpki.md), [BMP](bgp/bmp.md), [BGP-LS](bgp/bgp-ls.md),
  [tunnel encapsulation](bgp/tunnel-encapsulation.md),
  [gRPC API](bgp/grpc.md), [supported RFCs](bgp/rfcs.md).
- [krib](krib/_index.md): [design](krib/design.md),
  [configuration](krib/configuration.md), [gRPC API](krib/grpc.md),
  [future work](krib/future-work.md).
- [Contributing](contributing/_index.md):
  [development setup](contributing/setup.md), [testing](contributing/testing.md),
  [rules](contributing/rules.md).

Each directory is a sidebar section, and its `_index.md` is only an
index: one line and links to the pages. Each page starts with front matter:

- `title`, and `linkTitle` if the sidebar should show a different name.
- `weight`: the order in the sidebar. Design comes first, then Configuration.
- `sidebar.group`: folds pages under a name, like BGP's "Features".
- `sidebar.top`: lists the page above all sections.

Link to other pages with relative `.md` paths, so links work on GitHub and on the
site.
