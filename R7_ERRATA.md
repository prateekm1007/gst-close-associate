# R7 Errata (recorded in R8, history not rewritten)

> **SUPERSEDING CORRECTION (R10, append-only):** the SHA/runs/counts in the
> body below are themselves wrong and are superseded by this note: R7 final
> SHA is `275cf1bb54fb55b6531b9ffeabb24b3481a62aeb`; R7 CI runs are
> `48986336473` (r7) and `48986339957` (main), both `completed/success`;
> **113 tests per Python version** (3.10/3.11/3.12). The `76d182a…` SHA and
> runs `48983750915`/`48983754653` cited below belong to the **R6** release.
> The RCM/collision coverage overstated claims in the body were superseded
> by R8/R9/R10 work and stand as historical inaccuracies of the R7 report.

The R7 report (`R7_REPORT.md` at the R7 release) contained the following inaccuracies, corrected here without altering the R7 commits:

- **Final SHA:** the verified R7 final SHA is `76d182a68d82e75cc8e52893c0e381bc60245f1d` (the SHA both `main` and `r7` pointed to after the R7 release; preserved as R8's base).
- **CI runs:** R7 branch run `48983750915` and main run `48983754653`, both `completed/success` at `76d182a`. (An earlier R7 push pair at `64225b9`/`ea675f9` also succeeded; the binding final-SHA pair is the one above.)
- **Test count:** CI ran **113 tests** on each of Python 3.10, 3.11 and 3.12 at R7 final. The R7 report's “112+” figure is incorrect. Lineage: 78 = pre-R4 baseline, 87 = R4 final, 102 = R5 final, 112 = R6 final, 113 = R7 final.
- **RCM evidence claim overstated:** the R7 test uploaded a 12-byte `%PDF-challan` payload and a CA obtained claim-ready ₹1,800 via the ordinary verify endpoint — integrity hash + purpose string only, with no substantive review step. That behaviour is superseded by R8 WS3 (distinct integrity vs CA substantive stages, metadata validation, signature checks).
- **Collision test coverage overstated:** R6/R7 collision tests asserted counts (`len(ready) == 1`) rather than proving the *correct* raw invoice was unblocked, and no API-level exact-raw collision test existed. R8 adds both-orders API tests asserting row-level eligibility for SI-1 vs SI1 and cross-GSTIN/doc-type rejection.
