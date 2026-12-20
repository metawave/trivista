# Parsing and importing run one at a time per process: uploads of reports and SBOMs and the import of an SBOM
# evaluation (ADR 0004, ADR 0011).
# ponytail: keeps memory near 450 MB at the upload limit (Q78); a streaming parser would lift this ceiling.
module ImportLock
  MUTEX = Mutex.new

  def self.synchronize(&) = MUTEX.synchronize(&)
end
