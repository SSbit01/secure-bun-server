const PRODUCTION = "production";

export const production: boolean = process.env.NODE_ENV?.toLowerCase() === PRODUCTION || process.env.ENVIRONMENT?.toLowerCase() === PRODUCTION;
