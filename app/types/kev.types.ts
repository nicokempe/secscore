export interface KevCompactEntry {
  cveId: string
  dateAdded?: string
  vendorProject?: string
  product?: string
}

export interface KevCompactFile {
  catalogVersion?: string
  etag?: string
  lastModified?: string
  updatedAt: string
  items: KevCompactEntry[]
}

export interface KevMetaValue {
  dateAdded?: string
  vendorProject?: string
  product?: string
}

export interface KevRuntimeMetadata {
  catalogVersion?: string
  etag?: string
  lastModified?: string
  updatedAt?: string
}

export interface KevFullFile {
  catalogVersion?: unknown
  dateReleased?: unknown
  vulnerabilities?: unknown
}

export interface KevCompactCandidate {
  catalogVersion?: unknown
  etag?: unknown
  lastModified?: unknown
  updatedAt?: unknown
  items?: unknown
}

export interface KevStatus {
  catalogVersion?: string
  count: number
  updatedAt?: string
  etag?: string
  lastModified?: string
}

export interface KevRefreshResult {
  changed: boolean
  count: number
  updatedAt: string
}
