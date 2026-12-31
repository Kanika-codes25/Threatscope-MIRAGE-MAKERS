export const tone = { low: "text-low", medium: "text-medium", high: "text-high", critical: "text-high" };

export const label = (name = "") => name.replaceAll("_", " ").replace(/^\w/, (c) => c.toUpperCase());

// SQLite drops the timezone, so treat bare timestamps as UTC
export const when = (t) => new Date(/Z|[+-]\d\d:\d\d$/.test(t) ? t : `${t}Z`).toLocaleString();
