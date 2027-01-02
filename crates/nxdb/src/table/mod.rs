// =============================================================================
// File: crates/nxdb/src/table/mod.rs
// Purpose: tables with formulas, units and exact numbers (rows OMS-D1 to OMS-D6 of docs/roadmap/OMASHEET-CONCEPTS.md):
//            num.rs      exact decimals and fractions, units, uncertainty
//            formula.rs  the formula reader
//            sheet.rs    `.nxs` text <-> a book of sheets
//            calc.rs     calculation order, values, "which cells made this value"
//            file.rs     a book as a partition file (`nxdb import --nxs`, `nxdb export --nxs`)
//            view.rs     formulas over rows that stay in a CSV or Parquet file (`nxdb view`)
//            parquet.rs  the Parquet reader for views
//            context.rs  table rows as text for a store, with units and uncertainty kept
// Security controls: see each file; every one reads untrusted input within fixed limits.
// Dependencies: the crate's own (serde, serde_json, sha2, zstd); none added.
// =============================================================================

pub mod calc;
pub mod context;
pub mod file;
pub mod formula;
pub mod num;
mod parquet;
pub mod sheet;
pub mod view;
