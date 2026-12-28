
import "dotenv/config";

import { betterAuth } from "better-auth";
import { MongoClient } from "mongodb";
import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { jwt } from "better-auth/plugins";

// ========================================
// ENVIRONMENT CONFIGURATION
// ========================================

const MONGODB_URI = process.env.MONGODB_URI;
const BETTER_AUTH_SECRET = process.env.BETTER_AUTH_SECRET;

const BETTER_AUTH_URL = (
  process.env.BETTER_AUTH_URL || "http://localhost:5000"
).replace(/\/$/, "");

if (!MONGODB_URI) {
  throw new Error("MONGODB_URI is missing from .env");
}

if (!BETTER_AUTH_SECRET || BETTER_AUTH_SECRET.length < 32) {
  throw new Error(
    "BETTER_AUTH_SECRET must contain at least 32 characters."
  );
}

// ========================================
// TRUSTED FRONTEND ORIGINS
// ========================================

const trustedOrigins = [
  "http://localhost:3000",

  ...(process.env.CLIENT_URLS || process.env.CLIENT_URL || "")
    .split(",")
    .map((origin) => origin.trim().replace(/\/$/, ""))
    .filter(Boolean),
];

// ========================================
// GOOGLE OAUTH CONFIGURATION
// ========================================

const googleConfigured =
  Boolean(process.env.GOOGLE_CLIENT_ID) &&
  Boolean(process.env.GOOGLE_CLIENT_SECRET);

const socialProviders = {};

if (googleConfigured) {
  socialProviders.google = {
    clientId: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    scope: ["email", "profile"],
  };
} else {
  console.warn(
    "Google Login is disabled. Google credentials are missing."
  );
}

// ========================================
// MONGODB CONNECTION
// ========================================

const client = new MongoClient(MONGODB_URI);

export const db = client.db("krishihaat");

// ========================================
// BETTER AUTH CONFIGURATION
// ========================================

export const auth = betterAuth({
  database: mongodbAdapter(db, {
    client,
  }),

  secret: BETTER_AUTH_SECRET,

  baseURL: BETTER_AUTH_URL,

  trustedOrigins: [...new Set(trustedOrigins)],


advanced: {
  useSecureCookies: process.env.NODE_ENV === "production",
  defaultCookieAttributes: {
    sameSite: process.env.NODE_ENV === "production"
      ? "none"
      : "lax",
    secure: process.env.NODE_ENV === "production",
    httpOnly: true,
  },
},


  // ======================================
  // EMAIL AND PASSWORD AUTHENTICATION
  // ======================================

  emailAndPassword: {
    enabled: true,
    minPasswordLength: 6,
  },

  // ======================================
  // GOOGLE SOCIAL LOGIN
  // ======================================

  socialProviders,

  // ======================================
  // ACCOUNT LINKING
  // ======================================

  account: {
    accountLinking: {
      enabled: true,
      trustedProviders: ["google"],
      requireLocalEmailVerified: false,
    },
  },

  // ======================================
  // JWT PLUGIN
  // ======================================

  plugins: [jwt()],

  // ======================================
  // USER CONFIGURATION
  // ======================================

  user: {
    modelName: "users",

    additionalFields: {
      role: {
        type: "string",
        required: false,
        defaultValue: "user",
        input: true,
      },

      phone: {
        type: "string",
        required: false,
        defaultValue: "",
      },

      district: {
        type: "string",
        required: false,
        defaultValue: "",
      },

      address: {
        type: "string",
        required: false,
        defaultValue: "",
      },

      farmName: {
        type: "string",
        required: false,
        defaultValue: "",
      },

      isVerified: {
        type: "boolean",
        required: false,
        defaultValue: false,
        input: false,
      },
    },
  },

  // ======================================
  // DATABASE SECURITY HOOKS
  // ======================================

  databaseHooks: {
    user: {
      create: {
        before: async (user) => {
          const requestedRole =
            user.role === "operator" ? "operator" : "user";

          return {
            data: {
              ...user,

              role: requestedRole,

              isVerified: false,

              phone:
                typeof user.phone === "string"
                  ? user.phone.trim()
                  : "",

              district:
                typeof user.district === "string"
                  ? user.district.trim()
                  : "",

              address:
                typeof user.address === "string"
                  ? user.address.trim()
                  : "",

              farmName:
                requestedRole === "operator" &&
                typeof user.farmName === "string"
                  ? user.farmName.trim()
                  : "",
            },
          };
        },
      },
    },
  },
});


