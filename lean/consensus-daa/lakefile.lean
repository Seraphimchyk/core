import Lake
open Lake DSL

package «consensus-daa»

@[default_target]
lean_lib ConsensusDaa

@[default_target]
lean_exe axioms where
  root := `Axioms

@[default_target]
lean_exe «export-vectors» where
  root := `ExportVectors
