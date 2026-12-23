/-
  EmitGoldenVectors — Concatenates Golden Vectors from all 3 Disjoint SMAT Slots
  Honors `--stdout` (for CI diff checks) and `--out <path>` (default `../artifacts/golden_vectors.json`).
  Pure-Init Lean 4.37.0, LF-only canonical JSON output.
-/
import OpenSSHCodeCert

open OpenSSHCodeCert.Spec
open OpenSSHCodeCert.Proofs.Compositional

namespace EmitGoldenVectors

def allRows : List GoldenVector :=
  allGoldenVectors

def renderJson : String :=
  let total := allRows.length
  let ones := (allRows.filter (fun v => v.expectedAccept)).length
  let zeros := (allRows.filter (fun v => !v.expectedAccept)).length
  let body := String.intercalate ",\n" (allRows.map GoldenVector.toJson)
  "{\n" ++
  "  \"schema_version\": \"1.0\",\n" ++
  "  \"project\": \"OpenSSHCodeCert\",\n" ++
  "  \"upstream_tag\": \"V_10_6_P2\",\n" ++
  "  \"upstream_commit\": \"d449e662b6b8b8cb20e852d8084c269af1c5e8f1\",\n" ++
  "  \"lean_toolchain\": \"leanprover/lean4:v4.37.0\",\n" ++
  "  \"total_vectors\": " ++ toString total ++ ",\n" ++
  "  \"expected_ones\": " ++ toString ones ++ ",\n" ++
  "  \"expected_zeros\": " ++ toString zeros ++ ",\n" ++
  "  \"vectors\": [\n" ++
  body ++ "\n" ++
  "  ]\n" ++
  "}\n"

end EmitGoldenVectors

def main (args : List String) : IO Unit := do
  let json := EmitGoldenVectors.renderJson
  match args with
  | ["--stdout"] =>
      IO.print json
  | ["--out", p] =>
      let outPath := System.FilePath.mk p
      IO.FS.writeFile outPath json
      IO.println s!"Wrote {outPath} ({json.utf8ByteSize} bytes, {EmitGoldenVectors.allRows.length} vectors)"
  | [p] =>
      let outPath := System.FilePath.mk p
      IO.FS.writeFile outPath json
      IO.println s!"Wrote {outPath} ({json.utf8ByteSize} bytes, {EmitGoldenVectors.allRows.length} vectors)"
  | _ =>
      let outPath := System.FilePath.mk "../artifacts/golden_vectors.json"
      IO.FS.writeFile outPath json
      IO.println s!"Wrote {outPath} ({json.utf8ByteSize} bytes, {EmitGoldenVectors.allRows.length} vectors)"
