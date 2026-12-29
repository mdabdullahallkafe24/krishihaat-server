// ============================================
// KRISHIHAAT BACKEND
// PART 1 OF 4
// Server Setup, Authentication, Security,
// Common Helpers and Validation
// ============================================

import "dotenv/config";

import dns from "node:dns";
import express from "express";
import cors from "cors";
import { ObjectId } from "mongodb";
import { randomUUID } from "node:crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";
import {
  toNodeHandler,
  fromNodeHeaders,
} from "better-auth/node";

// ============================================
// DATABASE CONNECTION
// ============================================

dns.setServers(["8.8.8.8", "8.8.4.4"]);

console.log("Custom DNS configured:", dns.getServers());

// Better Auth and MongoDB are configured separately
// in auth.js. Do not duplicate their configuration here.

const { auth, db } = await import("./auth.js");

const app = express();

const PORT = Number(process.env.PORT || 5000);

// MongoDB collections

const usersCollection = db.collection("users");
const cropsCollection = db.collection("crops");
const batchesCollection = db.collection("batches");
const ordersCollection = db.collection("orders");
const paymentsCollection = db.collection("payments");

// ============================================
// ENVIRONMENT CONFIGURATION
// ============================================

const CLIENT_URL = (
  process.env.CLIENT_URL || "http://localhost:3000"
).replace(/\/$/, "");

const API_URL = (
  process.env.API_URL ||
  process.env.BETTER_AUTH_URL ||
  `http://localhost:${PORT}`
).replace(/\/$/, "");

const BETTER_AUTH_URL = (
  process.env.BETTER_AUTH_URL ||
  `http://localhost:${PORT}`
).replace(/\/$/, "");

const ALLOWED_ORIGINS = new Set(
  (
    process.env.CLIENT_URLS ||
    process.env.CLIENT_URL ||
    CLIENT_URL
  )
    .split(",")
    .map((origin) => origin.trim().replace(/\/$/, ""))
    .filter(Boolean)
);

ALLOWED_ORIGINS.add("http://localhost:3000");

const PAYMENT_RESULT_PATH =
  process.env.PAYMENT_RESULT_PATH || "/payment/result";

// SSLCommerz

const SSL_STORE_ID = process.env.SSLCOMMERZ_STORE_ID;
const SSL_STORE_PASSWORD = process.env.SSLCOMMERZ_STORE_PASSWORD;

const SSL_IS_LIVE =
  String(process.env.SSLCOMMERZ_IS_LIVE).toLowerCase() === "true";

const SSL_BASE_URL = SSL_IS_LIVE
  ? "https://securepay.sslcommerz.com"
  : "https://sandbox.sslcommerz.com";
  ALLOWED_ORIGINS.add(SSL_BASE_URL);

const SSL_INIT_URL =
  `${SSL_BASE_URL}/gwprocess/v4/api.php`;

const SSL_VALIDATE_URL =
  `${SSL_BASE_URL}/validator/api/validationserverAPI.php`;

// Gemini

const GEMINI_API_KEY = process.env.GEMINI_API_KEY || "";

const GEMINI_MODEL =
  process.env.GEMINI_MODEL || "gemini-2.5-flash";

// Google OAuth availability

const GOOGLE_ENABLED = Boolean(
  process.env.GOOGLE_CLIENT_ID &&
  process.env.GOOGLE_CLIENT_SECRET
);

// ============================================
// JWT PUBLIC KEY VERIFICATION
// ============================================

// Better Auth JWT plugin publishes public keys at JWKS.

const JWKS = createRemoteJWKSet(
  new URL(`${BETTER_AUTH_URL}/api/auth/jwks`)
);

// ============================================
// MIDDLEWARE
// ============================================

// CORS

app.use(
  cors({
    origin(origin, callback) {
      // Allow server-to-server requests.

      if (!origin) {
        return callback(null, true);
      }

      const normalizedOrigin = origin.replace(/\/$/, "");

      if (ALLOWED_ORIGINS.has(normalizedOrigin)) {
        return callback(null, true);
      }

      return callback(
        new Error("Origin is not allowed by CORS.")
      );
    },

    credentials: true,

    methods: [
      "GET",
      "POST",
      "PUT",
      "PATCH",
      "DELETE",
      "OPTIONS",
    ],

    allowedHeaders: [
      "Content-Type",
      "Authorization",
    ],
  })
);

// Better Auth handler must be registered before body parsers.

app.all(
  "/api/auth/*splat",
  toNodeHandler(auth)
);

// Body parsers

app.use(
  express.json({
    limit: "2mb",
  })
);

app.use(
  express.urlencoded({
    extended: false,
    limit: "2mb",
  })
);

// ============================================
// COMMON HELPERS
// ============================================

function escapeRegex(value = "") {
  return String(value).replace(
    /[.*+?^${}()|[\]\\]/g,
    "\\$&"
  );
}

function validObjectId(id) {
  return ObjectId.isValid(id);
}

function toObjectId(id) {
  return new ObjectId(String(id));
}

function getPage(value) {
  return Math.max(
    1,
    parseInt(value, 10) || 1
  );
}

function getLimit(value, fallback = 10) {
  return Math.min(
    50,
    Math.max(
      1,
      parseInt(value, 10) || fallback
    )
  );
}

function getPagination(page, limit, total) {
  return {
    page,
    limit,
    total,
    totalPages: Math.max(
      1,
      Math.ceil(total / limit)
    ),
  };
}

function getBatchIdFilter(batchId) {
  return {
    $in: [
      String(batchId),
      validObjectId(batchId)
        ? toObjectId(batchId)
        : null,
    ].filter(Boolean),
  };
}

function getUserId(user) {
  return String(
    user?.id || user?._id || ""
  );
}

function getAmount(value) {
  return Number(
    Number(value || 0).toFixed(2)
  );
}

function isValidAmount(value) {
  return (
    Number.isFinite(Number(value)) &&
    Number(value) > 0
  );
}

function sendError(res, status, message) {
  return res.status(status).json({
    success: false,
    message,
  });
}

// ============================================
// USER LOOKUP
// ============================================

function getUserLookupFilter(userId) {
  const id = String(userId || "");

  const conditions = [
    { id },
    { _id: id },
  ];

  if (validObjectId(id)) {
    conditions.push({
      _id: toObjectId(id),
    });
  }

  return {
    $or: conditions,
  };
}

// ============================================
// AUTHENTICATION
// ============================================

// Verify Better Auth JWT Bearer token.

async function getBearerUser(req) {
  const authorization = String(
    req.headers.authorization || ""
  );

  const match = authorization.match(
    /^Bearer\s+(.+)$/i
  );

  if (!match) {
    return null;
  }

  const token = match[1].trim();

  if (!token) {
    throw new Error("Bearer token is empty.");
  }

  // Verify token signature using Better Auth JWKS.

  const { payload } = await jwtVerify(
    token,
    JWKS
  );

  if (!payload.sub) {
    throw new Error(
      "JWT subject is missing."
    );
  }

  // Always get the latest role from MongoDB.
  // Never trust a role supplied by the frontend.

  const user = await usersCollection.findOne(
    getUserLookupFilter(payload.sub)
  );

  if (!user) {
    throw new Error(
      "User account not found."
    );
  }

  return {
    ...user,

    id: String(
      user.id || user._id || payload.sub
    ),
  };
}

// Get authenticated user.
// Supports both Bearer JWT and Better Auth session cookie.

async function getCurrentUser(req) {
  const authorization = String(
    req.headers.authorization || ""
  );

  if (/^Bearer\s+/i.test(authorization)) {
    return await getBearerUser(req);
  }

  const session = await auth.api.getSession({
    headers: fromNodeHeaders(req.headers),
  });

  return session?.user || null;
}

// ============================================
// AUTH MIDDLEWARE
// ============================================

async function requireAuth(req, res, next) {
  try {
    const user = await getCurrentUser(req);

    if (!user) {
      return sendError(
        res,
        401,
        "Please login first."
      );
    }

    req.currentUser = user;

    return next();
  } catch (error) {
    console.error(
      "Authentication error:",
      error.message || error
    );

    return sendError(
      res,
      401,
      "Invalid or expired authentication token."
    );
  }
}

// ============================================
// ROLE-BASED AUTHORIZATION
// ============================================

function requireRole(role) {
  return async (req, res, next) => {
    try {
      const user = await getCurrentUser(req);

      if (!user) {
        return sendError(
          res,
          401,
          "Please login first."
        );
      }

      if (user.role !== role) {
        return sendError(
          res,
          403,
          `${role} access required.`
        );
      }

      if (
        role === "operator" &&
        user.isVerified !== true
      ) {
        return sendError(
          res,
          403,
          "Your operator account is not verified yet."
        );
      }

      req.currentUser = user;

      return next();
    } catch (error) {
      console.error(
        `${role} authentication error:`,
        error.message || error
      );

      return sendError(
        res,
        401,
        "Invalid or expired authentication token."
      );
    }
  };
}

const requireAdmin = requireRole("admin");

const requireOperator = requireRole("operator");

const requireBuyer = requireRole("user");

// ============================================
// SEARCH HELPER
// ============================================

function makeSearchFilter(search, fields) {
  const keyword = String(search || "")
    .trim()
    .slice(0, 100);

  if (!keyword) {
    return null;
  }

  const regex = {
    $regex: escapeRegex(keyword),
    $options: "i",
  };

  return {
    $or: fields.map((field) => ({
      [field]: regex,
    })),
  };
}

// ============================================
// VALIDATION
// ============================================

function validateCrop(body, partial = false) {
  const errors = [];

  if (!partial || body.name !== undefined) {
    if (
      typeof body.name !== "string" ||
      body.name.trim().length < 2 ||
      body.name.trim().length > 80
    ) {
      errors.push(
        "Crop name must be between 2 and 80 characters."
      );
    }
  }

  if (!partial || body.category !== undefined) {
    if (
      typeof body.category !== "string" ||
      !body.category.trim()
    ) {
      errors.push(
        "Please provide a crop category."
      );
    }
  }

  if (!partial || body.season !== undefined) {
    if (
      typeof body.season !== "string" ||
      body.season.trim().length < 2
    ) {
      errors.push(
        "Season must be at least 2 characters."
      );
    }
  }

  if (!partial || body.description !== undefined) {
    if (
      typeof body.description !== "string" ||
      body.description.trim().length < 10
    ) {
      errors.push(
        "Description must be at least 10 characters."
      );
    }
  }

  if (
    body.image !== undefined &&
    typeof body.image !== "string"
  ) {
    errors.push("Invalid image value.");
  }

  if (
    body.isActive !== undefined &&
    typeof body.isActive !== "boolean"
  ) {
    errors.push(
      "isActive must be true or false."
    );
  }

  return errors;
}

// ============================================
// BATCH VALIDATION
// ============================================

function validateBatch(body, partial = false) {
  const errors = [];

  if (!partial || body.title !== undefined) {
    if (
      typeof body.title !== "string" ||
      body.title.trim().length < 4 ||
      body.title.trim().length > 120
    ) {
      errors.push(
        "Batch title must be between 4 and 120 characters."
      );
    }
  }

  if (!partial || body.cropId !== undefined) {
    if (
      typeof body.cropId !== "string" ||
      !validObjectId(body.cropId)
    ) {
      errors.push(
        "Please select a valid crop."
      );
    }
  }

  if (!partial || body.description !== undefined) {
    if (
      typeof body.description !== "string" ||
      body.description.trim().length < 15
    ) {
      errors.push(
        "Description must be at least 15 characters."
      );
    }
  }

  if (!partial || body.district !== undefined) {
    if (
      typeof body.district !== "string" ||
      !body.district.trim()
    ) {
      errors.push(
        "Please provide a district."
      );
    }
  }

  if (!partial || body.harvestDate !== undefined) {
    const date = new Date(body.harvestDate);

    if (
      !body.harvestDate ||
      Number.isNaN(date.getTime())
    ) {
      errors.push(
        "Please provide a valid harvest date."
      );
    } else if (
      !partial &&
      date <= new Date()
    ) {
      errors.push(
        "Harvest date must be in the future."
      );
    }
  }

  if (!partial || body.totalKg !== undefined) {
    const value = Number(body.totalKg);

    if (
      !Number.isInteger(value) ||
      value < 1
    ) {
      errors.push(
        "Total quantity must be a positive whole number."
      );
    }
  }

  if (!partial || body.pricePerKg !== undefined) {
    const value = Number(body.pricePerKg);

    if (
      !Number.isFinite(value) ||
      value <= 0
    ) {
      errors.push(
        "Price per kg must be greater than zero."
      );
    }
  }

  if (!partial || body.minOrderKg !== undefined) {
    const value = Number(body.minOrderKg);

    if (
      !Number.isInteger(value) ||
      value < 1
    ) {
      errors.push(
        "Minimum order must be a positive whole number."
      );
    }
  }

  if (!partial || body.deliveryCharge !== undefined) {
    const value = Number(body.deliveryCharge);

    if (
      !Number.isFinite(value) ||
      value < 0
    ) {
      errors.push(
        "Delivery charge cannot be negative."
      );
    }
  }

  if (
    body.image !== undefined &&
    typeof body.image !== "string"
  ) {
    errors.push("Invalid image value.");
  }

  return errors;
}

// ============================================
// BATCH UPDATE HELPER
// ============================================

function getBatchUpdates(body) {
  const allowedFields = [
    "title",
    "description",
    "image",
    "district",
    "harvestDate",
    "totalKg",
    "pricePerKg",
    "minOrderKg",
    "deliveryCharge",
  ];

  const updates = {};

  for (const field of allowedFields) {
    if (body[field] === undefined) {
      continue;
    }

    if (field === "harvestDate") {
      updates[field] = new Date(body[field]);
    } else if (
      [
        "totalKg",
        "pricePerKg",
        "minOrderKg",
        "deliveryCharge",
      ].includes(field)
    ) {
      updates[field] = Number(body[field]);
    } else {
      updates[field] = body[field].trim();
    }
  }

  return updates;
}

// ============================================
// PART 1 END
// NEXT: PART 2 — CROP & HARVEST BATCH APIs
// ============================================


// ============================================
// KRISHIHAAT BACKEND
// PART 2 OF 4
// User Profile, Crop CRUD, Harvest Batch APIs
// ============================================

// ============================================
// BASIC ROUTES
// ============================================

app.get("/", (req, res) => {
  return res.json({
    success: true,
    message: "KrishiHaat Server is running!",
    version: "1.0.0",
  });
});

app.get("/api/auth-status", (req, res) => {
  return res.json({
    success: true,
    message: "Better Auth backend is running.",
  });
});

// ============================================
// AUTH PROVIDER STATUS
// ============================================

app.get("/api/v1/auth/providers", (req, res) => {
  return res.json({
    success: true,
    data: {
      emailAndPassword: true,
      google: GOOGLE_ENABLED,
    },
  });
});

// ============================================
// CURRENT USER PROFILE
// ============================================

app.get("/api/v1/users/me", requireAuth, async (req, res) => {
  try {
    const userId = getUserId(req.currentUser);

    const user = await usersCollection.findOne(
      getUserLookupFilter(userId),
      {
        projection: {
          name: 1,
          email: 1,
          image: 1,
          role: 1,
          phone: 1,
          district: 1,
          address: 1,
          farmName: 1,
          isVerified: 1,
          createdAt: 1,
          updatedAt: 1,
        },
      }
    );

    if (!user) {
      return sendError(res, 404, "User profile not found.");
    }

    return res.json({
      success: true,
      data: { user },
    });
  } catch (error) {
    console.error("Get profile error:", error);
    return sendError(res, 500, "Unable to load profile.");
  }
});

// ============================================
// UPDATE CURRENT USER PROFILE
// ============================================

app.patch("/api/v1/users/me", requireAuth, async (req, res) => {
  try {
    const body = req.body || {};
    const updates = {};

    // Protected fields must never be changed here.

    if (
      body.role !== undefined ||
      body.email !== undefined ||
      body.isVerified !== undefined
    ) {
      return sendError(
        res,
        400,
        "Email, role and verification status cannot be changed."
      );
    }

    if (body.name !== undefined) {
      if (
        typeof body.name !== "string" ||
        body.name.trim().length < 2 ||
        body.name.trim().length > 80
      ) {
        return sendError(
          res,
          400,
          "Name must contain 2 to 80 characters."
        );
      }

      updates.name = body.name.trim();
    }

    if (body.image !== undefined) {
      if (
        typeof body.image !== "string" ||
        body.image.length > 1000
      ) {
        return sendError(res, 400, "Invalid profile image.");
      }

      const image = body.image.trim();

      if (image) {
        try {
          const parsed = new URL(image);

          if (!["http:", "https:"].includes(parsed.protocol)) {
            throw new Error("Invalid image URL.");
          }
        } catch {
          return sendError(
            res,
            400,
            "Image must be a valid HTTP or HTTPS URL."
          );
        }
      }

      updates.image = image;
    }

    if (body.phone !== undefined) {
      if (
        typeof body.phone !== "string" ||
        body.phone.trim().length > 30
      ) {
        return sendError(res, 400, "Invalid phone number.");
      }

      updates.phone = body.phone.trim();
    }

    if (body.district !== undefined) {
      if (
        typeof body.district !== "string" ||
        body.district.trim().length > 80
      ) {
        return sendError(res, 400, "Invalid district.");
      }

      updates.district = body.district.trim();
    }

    if (body.address !== undefined) {
      if (
        typeof body.address !== "string" ||
        body.address.trim().length > 300
      ) {
        return sendError(res, 400, "Invalid address.");
      }

      updates.address = body.address.trim();
    }

    if (body.farmName !== undefined) {
      if (req.currentUser.role !== "operator") {
        return sendError(
          res,
          403,
          "Only operators can update farm name."
        );
      }

      if (
        typeof body.farmName !== "string" ||
        body.farmName.trim().length > 120
      ) {
        return sendError(res, 400, "Invalid farm name.");
      }

      updates.farmName = body.farmName.trim();
    }

    if (!Object.keys(updates).length) {
      return sendError(res, 400, "No profile changes provided.");
    }

    updates.updatedAt = new Date();

    const userId = getUserId(req.currentUser);

    const result = await usersCollection.updateOne(
      getUserLookupFilter(userId),
      { $set: updates }
    );

    if (!result.matchedCount) {
      return sendError(res, 404, "User not found.");
    }

    const updatedUser = await usersCollection.findOne(
      getUserLookupFilter(userId),
      {
        projection: {
          name: 1,
          email: 1,
          image: 1,
          role: 1,
          phone: 1,
          district: 1,
          address: 1,
          farmName: 1,
          isVerified: 1,
          createdAt: 1,
          updatedAt: 1,
        },
      }
    );

    return res.json({
      success: true,
      message: "Profile updated successfully.",
      data: { user: updatedUser },
    });
  } catch (error) {
    console.error("Update profile error:", error);
    return sendError(res, 500, "Unable to update profile.");
  }
});

// ============================================
// BUYER DASHBOARD STATISTICS
// ============================================

app.get("/api/v1/users/me/stats", requireAuth, async (req, res) => {
  try {
    const userId = getUserId(req.currentUser);

    const [result] = await ordersCollection.aggregate([
      {
        $match: { userId },
      },
      {
        $facet: {
          summary: [
            {
              $group: {
                _id: null,
                totalOrders: { $sum: 1 },
                activeOrders: {
                  $sum: {
                    $cond: [
                      {
                        $in: [
                          "$status",
                          ["confirmed", "dispatched"],
                        ],
                      },
                      1,
                      0,
                    ],
                  },
                },
                totalKgPurchased: {
                  $sum: {
                    $cond: [
                      { $eq: ["$paymentStatus", "paid"] },
                      "$quantityKg",
                      0,
                    ],
                  },
                },
                totalSpent: {
                  $sum: {
                    $cond: [
                      { $eq: ["$paymentStatus", "paid"] },
                      "$totalAmount",
                      0,
                    ],
                  },
                },
              },
            },
          ],
          recentOrders: [
            { $sort: { createdAt: -1 } },
            { $limit: 5 },
          ],
        },
      },
    ]).toArray();

    const summary = result?.summary?.[0] || {
      totalOrders: 0,
      activeOrders: 0,
      totalKgPurchased: 0,
      totalSpent: 0,
    };

    return res.json({
      success: true,
      data: {
        totalOrders: summary.totalOrders || 0,
        activeOrders: summary.activeOrders || 0,
        totalKgPurchased: summary.totalKgPurchased || 0,
        totalSpent: summary.totalSpent || 0,
        recentOrders: result?.recentOrders || [],
      },
    });
  } catch (error) {
    console.error("Buyer dashboard stats error:", error);
    return sendError(res, 500, "Unable to load buyer statistics.");
  }
});

// ============================================
// PUBLIC CROP LIST
// ============================================

app.get("/api/v1/crops", async (req, res) => {
  try {
    const crops = await cropsCollection
      .find({ isActive: true })
      .sort({ name: 1 })
      .toArray();

    return res.json({
      success: true,
      data: { crops },
    });
  } catch (error) {
    console.error("Get crops error:", error);
    return sendError(res, 500, "Unable to load crops.");
  }
});

// ============================================
// ADMIN: GET ALL CROPS
// ============================================

app.get("/api/v1/crops/admin/all", requireAdmin, async (req, res) => {
  try {
    const page = getPage(req.query.page);
    const limit = getLimit(req.query.limit, 8);

    const filter = {};

    if (req.query.search) {
      filter.name = {
        $regex: escapeRegex(
          String(req.query.search).trim().slice(0, 80)
        ),
        $options: "i",
      };
    }

    if (req.query.category) {
      filter.category = String(req.query.category);
    }

    if (req.query.active === "true") {
      filter.isActive = true;
    }

    if (req.query.active === "false") {
      filter.isActive = false;
    }

    const sort =
      req.query.sort === "name"
        ? { name: 1 }
        : { createdAt: -1 };

    const total = await cropsCollection.countDocuments(filter);

    const crops = await cropsCollection
      .find(filter)
      .sort(sort)
      .skip((page - 1) * limit)
      .limit(limit)
      .toArray();

    return res.json({
      success: true,
      data: {
        crops,
        pagination: getPagination(page, limit, total),
      },
    });
  } catch (error) {
    console.error("Admin get crops error:", error);
    return sendError(res, 500, "Unable to load crops.");
  }
});

// ============================================
// ADMIN: CREATE CROP
// ============================================

app.post("/api/v1/crops", requireAdmin, async (req, res) => {
  try {
    const errors = validateCrop(req.body || {});

    if (errors.length) {
      return res.status(400).json({
        success: false,
        message: errors[0],
        errors,
      });
    }

    const crop = {
      name: req.body.name.trim(),
      category: req.body.category.trim(),
      season: req.body.season.trim(),
      description: req.body.description.trim(),
      image: (req.body.image || "").trim(),
      isActive: req.body.isActive ?? true,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const existing = await cropsCollection.findOne({
      name: {
        $regex: `^${escapeRegex(crop.name)}$`,
        $options: "i",
      },
    });

    if (existing) {
      return sendError(
        res,
        409,
        "A crop with this name already exists."
      );
    }

    const result = await cropsCollection.insertOne(crop);
    crop._id = result.insertedId;

    return res.status(201).json({
      success: true,
      message: "Crop created successfully.",
      data: { crop },
    });
  } catch (error) {
    console.error("Create crop error:", error);
    return sendError(res, 500, "Unable to create crop.");
  }
});

// ============================================
// ADMIN: UPDATE CROP
// ============================================

app.patch("/api/v1/crops/:id", requireAdmin, async (req, res) => {
  try {
    if (!validObjectId(req.params.id)) {
      return sendError(res, 400, "Invalid crop ID.");
    }

    const errors = validateCrop(req.body || {}, true);

    if (errors.length) {
      return res.status(400).json({
        success: false,
        message: errors[0],
        errors,
      });
    }

    const allowedFields = [
      "name",
      "category",
      "season",
      "description",
      "image",
      "isActive",
    ];

    const updates = {};

    for (const field of allowedFields) {
      if (req.body[field] !== undefined) {
        updates[field] =
          typeof req.body[field] === "string"
            ? req.body[field].trim()
            : req.body[field];
      }
    }

    if (!Object.keys(updates).length) {
      return sendError(res, 400, "No valid fields provided.");
    }

    const cropId = toObjectId(req.params.id);

    if (updates.name) {
      const duplicate = await cropsCollection.findOne({
        _id: { $ne: cropId },
        name: {
          $regex: `^${escapeRegex(updates.name)}$`,
          $options: "i",
        },
      });

      if (duplicate) {
        return sendError(
          res,
          409,
          "Another crop already uses this name."
        );
      }
    }

    updates.updatedAt = new Date();

    const result = await cropsCollection.updateOne(
      { _id: cropId },
      { $set: updates }
    );

    if (!result.matchedCount) {
      return sendError(res, 404, "Crop not found.");
    }

    const crop = await cropsCollection.findOne({
      _id: cropId,
    });

    return res.json({
      success: true,
      message: "Crop updated successfully.",
      data: { crop },
    });
  } catch (error) {
    console.error("Update crop error:", error);
    return sendError(res, 500, "Unable to update crop.");
  }
});

// ============================================
// ADMIN: DELETE CROP
// ============================================

app.delete("/api/v1/crops/:id", requireAdmin, async (req, res) => {
  try {
    if (!validObjectId(req.params.id)) {
      return sendError(res, 400, "Invalid crop ID.");
    }

    const cropId = toObjectId(req.params.id);

    const crop = await cropsCollection.findOne({
      _id: cropId,
    });

    if (!crop) {
      return sendError(res, 404, "Crop not found.");
    }

    const usedInBatch = await batchesCollection.findOne({
      cropId: {
        $in: [cropId.toString(), cropId],
      },
    });

    if (usedInBatch) {
      return sendError(
        res,
        409,
        "This crop is used by existing batches. Deactivate it instead."
      );
    }

    await cropsCollection.deleteOne({
      _id: cropId,
    });

    return res.json({
      success: true,
      message: "Crop deleted successfully.",
    });
  } catch (error) {
    console.error("Delete crop error:", error);
    return sendError(res, 500, "Unable to delete crop.");
  }
});

// ============================================
// PUBLIC: HARVEST BATCH LIST
// Search, Filter, Sort and Pagination
// ============================================

app.get("/api/v1/batches", async (req, res) => {
  try {
    const page = getPage(req.query.page);
    const limit = getLimit(req.query.limit, 9);

    const filter = {
      status: "open",
      availableKg: { $gt: 0 },
      harvestDate: { $gt: new Date() },
    };

    // Search by title, crop, district or farm.

    if (req.query.search) {
      const search = makeSearchFilter(
        req.query.search,
        [
          "title",
          "cropName",
          "district",
          "farmName",
          "operatorName",
        ]
      );

      if (search) {
        filter.$or = search.$or;
      }
    }

    // Crop filter.

    if (req.query.cropId) {
      if (!validObjectId(String(req.query.cropId))) {
        return sendError(res, 400, "Invalid crop ID.");
      }

      filter.cropId = String(req.query.cropId);
    }

    // Category filter.

    if (req.query.category) {
      filter.category = {
        $regex: escapeRegex(String(req.query.category).trim()),
        $options: "i",
      };
    }

    // District filter.

    if (req.query.district) {
      filter.district = {
        $regex: escapeRegex(String(req.query.district).trim()),
        $options: "i",
      };
    }

    // Sorting.

    const sortOptions = {
      newest: { createdAt: -1 },
      oldest: { createdAt: 1 },
      "price-low": { pricePerKg: 1 },
      "price-high": { pricePerKg: -1 },
      soonest: { harvestDate: 1 },
      latest: { harvestDate: -1 },
    };

    const sort =
      sortOptions[String(req.query.sort)] ||
      sortOptions.newest;

    const total = await batchesCollection.countDocuments(filter);

    const batches = await batchesCollection
      .find(filter)
      .sort(sort)
      .skip((page - 1) * limit)
      .limit(limit)
      .toArray();

    return res.json({
      success: true,
      data: {
        batches,
        pagination: getPagination(page, limit, total),
      },
    });
  } catch (error) {
    console.error("Get public batches error:", error);
    return sendError(res, 500, "Unable to load harvest batches.");
  }
});

// ============================================
// PUBLIC: FEATURED HOME PAGE BATCHES
// ============================================

app.get("/api/v1/batches/featured", async (req, res) => {
  try {
    const batches = await batchesCollection
      .find({
        status: "open",
        availableKg: { $gt: 0 },
        harvestDate: { $gt: new Date() },
      })
      .sort({ createdAt: -1 })
      .limit(6)
      .toArray();

    return res.json({
      success: true,
      data: { batches },
    });
  } catch (error) {
    console.error("Featured batches error:", error);
    return sendError(res, 500, "Unable to load featured batches.");
  }
});

// ============================================
// PUBLIC: SINGLE BATCH DETAILS
// ============================================

app.get("/api/v1/batches/:id", async (req, res) => {
  try {
    if (!validObjectId(req.params.id)) {
      return sendError(res, 400, "Invalid batch ID.");
    }

    const batch = await batchesCollection.findOne({
      _id: toObjectId(req.params.id),
    });

    if (!batch) {
      return sendError(res, 404, "Batch not found.");
    }

    return res.json({
      success: true,
      data: { batch },
    });
  } catch (error) {
    console.error("Get batch details error:", error);
    return sendError(res, 500, "Unable to load batch details.");
  }
});

// ============================================
// OPERATOR: MY BATCHES
// ============================================

app.get(
  "/api/v1/batches/operator/my",
  requireOperator,
  async (req, res) => {
    try {
      const page = getPage(req.query.page);
      const limit = getLimit(req.query.limit, 9);

      const filter = {
        operatorId: getUserId(req.currentUser),
      };

      if (req.query.search) {
        const search = makeSearchFilter(
          req.query.search,
          ["title", "cropName", "district"]
        );

        if (search) {
          filter.$or = search.$or;
        }
      }

      if (req.query.status) {
        filter.status = String(req.query.status);
      }

      const sortOptions = {
        newest: { createdAt: -1 },
        oldest: { createdAt: 1 },
        soonest: { harvestDate: 1 },
        "price-low": { pricePerKg: 1 },
        "price-high": { pricePerKg: -1 },
      };

      const sort =
        sortOptions[String(req.query.sort)] ||
        sortOptions.newest;

      const total = await batchesCollection.countDocuments(filter);

      const batches = await batchesCollection
        .find(filter)
        .sort(sort)
        .skip((page - 1) * limit)
        .limit(limit)
        .toArray();

      return res.json({
        success: true,
        data: {
          batches,
          pagination: getPagination(page, limit, total),
        },
      });
    } catch (error) {
      console.error("Get operator batches error:", error);
      return sendError(res, 500, "Unable to load your batches.");
    }
  }
);

// ============================================
// OPERATOR: DASHBOARD STATISTICS
// ============================================

app.get(
  "/api/v1/batches/operator/stats",
  requireAuth,
  async (req, res) => {
    try {
      if (req.currentUser.role !== "operator") {
        return sendError(res, 403, "Operator access required.");
      }

      const operatorId = getUserId(req.currentUser);

      const [batchStats] = await batchesCollection.aggregate([
        { $match: { operatorId } },
        {
          $group: {
            _id: null,
            totalBatches: { $sum: 1 },
            openBatches: {
              $sum: {
                $cond: [
                  { $eq: ["$status", "open"] },
                  1,
                  0,
                ],
              },
            },
          },
        },
      ]).toArray();

      const [orderStats] = await ordersCollection.aggregate([
        {
          $match: {
            operatorId,
            paymentStatus: "paid",
          },
        },
        {
          $group: {
            _id: null,
            totalKgSold: { $sum: "$quantityKg" },
            totalRevenue: { $sum: "$totalAmount" },
          },
        },
      ]).toArray();

      const recentOrders = await ordersCollection
        .find({ operatorId })
        .sort({ createdAt: -1 })
        .limit(5)
        .toArray();

      return res.json({
        success: true,
        data: {
          totalBatches: batchStats?.totalBatches || 0,
          openBatches: batchStats?.openBatches || 0,
          totalKgSold: orderStats?.totalKgSold || 0,
          totalRevenue: orderStats?.totalRevenue || 0,
          recentOrders,
          isVerified: req.currentUser.isVerified === true,
        },
      });
    } catch (error) {
      console.error("Operator stats error:", error);
      return sendError(res, 500, "Unable to load operator statistics.");
    }
  }
);

// ============================================
// OPERATOR: CREATE HARVEST BATCH
// ============================================

app.post(
  "/api/v1/batches",
  requireOperator,
  async (req, res) => {
    try {
      const errors = validateBatch(req.body || {});

      if (errors.length) {
        return res.status(400).json({
          success: false,
          message: errors[0],
          errors,
        });
      }

      const crop = await cropsCollection.findOne({
        _id: toObjectId(req.body.cropId),
        isActive: true,
      });

      if (!crop) {
        return sendError(
          res,
          400,
          "Selected crop is not available."
        );
      }

      if (
        Number(req.body.minOrderKg) >
        Number(req.body.totalKg)
      ) {
        return sendError(
          res,
          400,
          "Minimum order cannot exceed total quantity."
        );
      }

      const batch = {
        cropId: crop._id.toString(),
        cropName: crop.name,
        category: crop.category,
        cropCategory: crop.category,

        title: req.body.title.trim(),
        description: req.body.description.trim(),
        image: (req.body.image || "").trim(),

        district: req.body.district.trim(),
        harvestDate: new Date(req.body.harvestDate),

        totalKg: Number(req.body.totalKg),
        availableKg: Number(req.body.totalKg),
        pricePerKg: Number(req.body.pricePerKg),
        minOrderKg: Number(req.body.minOrderKg),
        deliveryCharge: Number(req.body.deliveryCharge),

        status: "open",

        operatorId: getUserId(req.currentUser),
        operatorName: req.currentUser.name || "",
        operatorEmail: req.currentUser.email || "",
        farmName: req.currentUser.farmName || "",

        createdAt: new Date(),
        updatedAt: new Date(),
      };

      const result = await batchesCollection.insertOne(batch);

      batch._id = result.insertedId;

      return res.status(201).json({
        success: true,
        message: "Harvest batch created successfully.",
        data: { batch },
      });
    } catch (error) {
      console.error("Create batch error:", error);
      return sendError(res, 500, "Unable to create harvest batch.");
    }
  }
);

// ============================================
// OPERATOR: SINGLE BATCH DETAILS
// ============================================

app.get(
  "/api/v1/batches/operator/:id",
  requireOperator,
  async (req, res) => {
    try {
      if (!validObjectId(req.params.id)) {
        return sendError(res, 400, "Invalid batch ID.");
      }

      const batch = await batchesCollection.findOne({
        _id: toObjectId(req.params.id),
        operatorId: getUserId(req.currentUser),
      });

      if (!batch) {
        return sendError(
          res,
          404,
          "Batch not found or you do not own this batch."
        );
      }

      return res.json({
        success: true,
        data: { batch },
      });
    } catch (error) {
      console.error("Operator batch detail error:", error);
      return sendError(res, 500, "Unable to load this batch.");
    }
  }
);

// ============================================
// OPERATOR: UPDATE HARVEST BATCH
// Only open batches can be edited.
// ============================================

app.patch(
  "/api/v1/batches/:id",
  requireOperator,
  async (req, res) => {
    try {
      if (!validObjectId(req.params.id)) {
        return sendError(res, 400, "Invalid batch ID.");
      }

      const batchId = toObjectId(req.params.id);
      const operatorId = getUserId(req.currentUser);

      const existingBatch = await batchesCollection.findOne({
        _id: batchId,
        operatorId,
      });

      if (!existingBatch) {
        return sendError(
          res,
          404,
          "Batch not found or you do not own it."
        );
      }

      if (existingBatch.status !== "open") {
        return sendError(
          res,
          400,
          "Only open batches can be edited."
        );
      }

      const errors = validateBatch(req.body || {}, true);

      if (errors.length) {
        return res.status(400).json({
          success: false,
          message: errors[0],
          errors,
        });
      }

      const updates = getBatchUpdates(req.body || {});

      if (!Object.keys(updates).length) {
        return sendError(res, 400, "No valid fields provided.");
      }

      const totalKg =
        updates.totalKg ?? Number(existingBatch.totalKg);

      const minOrderKg =
        updates.minOrderKg ?? Number(existingBatch.minOrderKg);

      if (minOrderKg > totalKg) {
        return sendError(
          res,
          400,
          "Minimum order cannot exceed total quantity."
        );
      }

      if (updates.harvestDate) {
        const oldDate = new Date(
          existingBatch.harvestDate
        ).toDateString();

        const newDate = updates.harvestDate.toDateString();

        if (
          oldDate !== newDate &&
          updates.harvestDate <= new Date()
        ) {
          return sendError(
            res,
            400,
            "A changed harvest date must be in the future."
          );
        }
      }

      if (updates.totalKg !== undefined) {
        const alreadySold =
          Number(existingBatch.totalKg || 0) -
          Number(existingBatch.availableKg || 0);

        if (updates.totalKg < alreadySold) {
          return sendError(
            res,
            400,
            "Total quantity cannot be below the quantity already sold."
          );
        }

        updates.availableKg = updates.totalKg - alreadySold;
      }

      updates.updatedAt = new Date();

      const result = await batchesCollection.updateOne(
        {
          _id: batchId,
          operatorId,
          status: "open",
        },
        { $set: updates }
      );

      if (!result.matchedCount) {
        return sendError(
          res,
          409,
          "Batch is no longer available for editing."
        );
      }

      const batch = await batchesCollection.findOne({
        _id: batchId,
      });

      return res.json({
        success: true,
        message: "Batch updated successfully.",
        data: { batch },
      });
    } catch (error) {
      console.error("Update batch error:", error);
      return sendError(res, 500, "Unable to update batch.");
    }
  }
);

// ============================================
// OPERATOR: CHANGE BATCH STATUS
// Open -> Dispatched -> Delivered
// Open -> Cancelled
// ============================================

app.patch(
  "/api/v1/batches/:id/status",
  requireOperator,
  async (req, res) => {
    try {
      if (!validObjectId(req.params.id)) {
        return sendError(res, 400, "Invalid batch ID.");
      }

      const batchId = toObjectId(req.params.id);
      const operatorId = getUserId(req.currentUser);

      const batch = await batchesCollection.findOne({
        _id: batchId,
        operatorId,
      });

      if (!batch) {
        return sendError(
          res,
          404,
          "Batch not found or you do not own it."
        );
      }

      const nextStatus = String(req.body.status || "");

      const allowedTransitions = {
        open: ["dispatched", "cancelled"],
        dispatched: ["delivered"],
        delivered: [],
        cancelled: [],
        sold_out: [],
      };

      if (
        !allowedTransitions[batch.status]?.includes(nextStatus)
      ) {
        return sendError(
          res,
          400,
          `Cannot change batch status from ${batch.status} to ${nextStatus}.`
        );
      }

      const now = new Date();

      const result = await batchesCollection.updateOne(
        {
          _id: batchId,
          operatorId,
          status: batch.status,
        },
        {
          $set: {
            status: nextStatus,
            updatedAt: now,
          },
        }
      );

      if (!result.modifiedCount) {
        return sendError(
          res,
          409,
          "Batch status changed. Please refresh and try again."
        );
      }

      // Orders follow the batch lifecycle.

      if (nextStatus === "dispatched") {
        await ordersCollection.updateMany(
          {
            batchId: String(batchId),
            paymentStatus: "paid",
            status: "confirmed",
          },
          {
            $set: {
              status: "dispatched",
              updatedAt: now,
            },
          }
        );
      }

      if (nextStatus === "delivered") {
        await ordersCollection.updateMany(
          {
            batchId: String(batchId),
            paymentStatus: "paid",
            status: "dispatched",
          },
          {
            $set: {
              status: "delivered",
              deliveredAt: now,
              updatedAt: now,
            },
          }
        );
      }

      if (nextStatus === "cancelled") {
        // Paid orders require manual refund processing.

        await ordersCollection.updateMany(
          {
            batchId: String(batchId),
            paymentStatus: "paid",
            status: {
              $in: ["confirmed", "dispatched"],
            },
          },
          {
            $set: {
              status: "refund_pending",
              paymentStatus: "refund_pending",
              updatedAt: now,
            },
          }
        );

        // Unpaid orders are cancelled.

        await ordersCollection.updateMany(
          {
            batchId: String(batchId),
            paymentStatus: "unpaid",
            status: "pending",
          },
          {
            $set: {
              status: "cancelled",
              updatedAt: now,
            },
          }
        );
      }

      const updatedBatch = await batchesCollection.findOne({
        _id: batchId,
      });

      return res.json({
        success: true,
        message:
          nextStatus === "cancelled"
            ? "Batch cancelled. Paid orders are marked Refund Pending."
            : `Batch marked as ${nextStatus}.`,
        data: { batch: updatedBatch },
      });
    } catch (error) {
      console.error("Update batch status error:", error);
      return sendError(res, 500, "Unable to update batch status.");
    }
  }
);

// ============================================
// OPERATOR: DELETE HARVEST BATCH
// Only batches without orders can be deleted.
// ============================================

app.delete(
  "/api/v1/batches/:id",
  requireOperator,
  async (req, res) => {
    try {
      if (!validObjectId(req.params.id)) {
        return sendError(res, 400, "Invalid batch ID.");
      }

      const batchId = toObjectId(req.params.id);
      const operatorId = getUserId(req.currentUser);

      const batch = await batchesCollection.findOne({
        _id: batchId,
        operatorId,
      });

      if (!batch) {
        return sendError(
          res,
          404,
          "Batch not found or you do not own it."
        );
      }

      const hasOrders = await ordersCollection.findOne({
        batchId: String(batchId),
      });

      if (hasOrders) {
        return sendError(
          res,
          409,
          "This batch has orders and cannot be deleted."
        );
      }

      await batchesCollection.deleteOne({
        _id: batchId,
        operatorId,
      });

      return res.json({
        success: true,
        message: "Batch deleted successfully.",
      });
    } catch (error) {
      console.error("Delete batch error:", error);
      return sendError(res, 500, "Unable to delete batch.");
    }
  }
);

// ============================================
// OPERATOR: BATCH BUYER / ORDER LIST
// ============================================

app.get(


  [
  "/api/v1/batches/operator/:id/orders",
  "/api/v1/orders/batch/:id"
],

  requireOperator,
  async (req, res) => {
    try {
      if (!validObjectId(req.params.id)) {
        return sendError(res, 400, "Invalid batch ID.");
      }

      const batchId = toObjectId(req.params.id);
      const operatorId = getUserId(req.currentUser);

      const batch = await batchesCollection.findOne({
        _id: batchId,
        operatorId,
      });

      if (!batch) {
        return sendError(
          res,
          404,
          "Batch not found or you do not own it."
        );
      }

      const orders = await ordersCollection
        .find({
          batchId: String(batchId),
        })
        .sort({ createdAt: -1 })
        .toArray();

      const paidOrders = orders.filter(
        (order) => order.paymentStatus === "paid"
      );

      const totalKgSold = paidOrders.reduce(
        (sum, order) => sum + Number(order.quantityKg || 0),
        0
      );

      const revenue = paidOrders.reduce(
        (sum, order) => sum + Number(order.totalAmount || 0),
        0
      );

      return res.json({
        success: true,
        data: {
          batch,
          orders,
          summary: {
            totalOrders: orders.length,
            totalKgSold,
            availableKg: Number(batch.availableKg || 0),
            revenue,
          },
        },
      });
    } catch (error) {
      console.error("Batch orders error:", error);
      return sendError(res, 500, "Unable to load batch orders.");
    }
  }
);

// ============================================
// ADMIN: ALL HARVEST BATCHES
// ============================================

app.get(
  "/api/v1/batches/admin/all",
  requireAdmin,
  async (req, res) => {
    try {
      const page = getPage(req.query.page);
      const limit = getLimit(req.query.limit, 10);

      const filter = {};

      if (req.query.search) {
        const search = makeSearchFilter(
          req.query.search,
          [
            "title",
            "cropName",
            "district",
            "operatorName",
            "farmName",
          ]
        );

        if (search) {
          filter.$or = search.$or;
        }
      }

      if (req.query.status) {
        filter.status = String(req.query.status);
      }

      if (req.query.category) {
        filter.category = String(req.query.category);
      }

      const total = await batchesCollection.countDocuments(filter);

      const batches = await batchesCollection
        .find(filter)
        .sort({ createdAt: -1 })
        .skip((page - 1) * limit)
        .limit(limit)
        .toArray();

      return res.json({
        success: true,
        data: {
          batches,
          pagination: getPagination(page, limit, total),
        },
      });
    } catch (error) {
      console.error("Admin get batches error:", error);
      return sendError(res, 500, "Unable to load all batches.");
    }
  }
);

// ============================================
// PART 2 END
// NEXT: PART 3 — ORDERS & SSLCOMMERZ PAYMENTS
// ============================================

// ============================================
// KRISHIHAAT BACKEND
// PART 3 OF 4
// Orders, SSLCommerz & Payment Security
// ============================================

// ============================================
// PAYMENT HELPERS
// ============================================

function getFrontendPaymentUrl(status, orderId = "") {
  const params = new URLSearchParams({
    status,
    ...(orderId ? { orderId } : {}),
  });

  return `${CLIENT_URL}${PAYMENT_RESULT_PATH}?${params.toString()}`;
}

function getPaymentCollectionFilter(transactionId) {
  return {
    transactionId: String(transactionId),
  };
}

async function restoreReservedStock(payment) {
  if (!payment || payment.stockRestored) {
    return false;
  }

  const paymentResult = await paymentsCollection.updateOne(
    {
      _id: payment._id,
      status: { $in: ["pending", "failed", "cancelled"] },
      stockRestored: { $ne: true },
    },
    {
      $set: {
        stockRestored: true,
        updatedAt: new Date(),
      },
    }
  );

  if (!paymentResult.modifiedCount) {
    return false;
  }

  await batchesCollection.updateOne(
    {
      _id: toObjectId(payment.batchId),
    },
    {
      $inc: {
        availableKg: Number(payment.quantityKg),
      },
      $set: {
        updatedAt: new Date(),
      },
    }
  );

  await ordersCollection.updateOne(
    {
      _id: toObjectId(payment.orderId),
      paymentStatus: { $ne: "paid" },
    },
    {
      $set: {
        status: "cancelled",
        paymentStatus: payment.status,
        updatedAt: new Date(),
      },
    }
  );

  return true;
}

// ============================================
// SSLCOMMERZ SERVER VALIDATION
// ============================================

async function validateSSLCommerzPayment(valId) {
  if (!SSL_STORE_ID || !SSL_STORE_PASSWORD) {
    throw new Error(
      "SSLCommerz credentials are not configured."
    );
  }

  if (!valId || typeof valId !== "string") {
    throw new Error("Invalid SSLCommerz validation ID.");
  }

  const params = new URLSearchParams({
    val_id: valId,
    store_id: SSL_STORE_ID,
    store_passwd: SSL_STORE_PASSWORD,
    format: "json",
  });

  const response = await fetch(
    `${SSL_VALIDATE_URL}?${params.toString()}`,
    {
      method: "GET",
      signal: AbortSignal.timeout(20000),
    }
  );

  if (!response.ok) {
    throw new Error(
      "SSLCommerz validation service is unavailable."
    );
  }

  const data = await response.json();

  if (
    !["VALID", "VALIDATED"].includes(
      String(data.status || "").toUpperCase()
    )
  ) {
    throw new Error(
      "SSLCommerz payment could not be validated."
    );
  }

  return data;
}

// ============================================
// PAYMENT COMPLETION
// ============================================

async function completePayment(validationData) {
  const transactionId = String(
    validationData.tran_id || ""
  );

  if (!transactionId) {
    throw new Error("Transaction ID is missing.");
  }

  const payment = await paymentsCollection.findOne(
    getPaymentCollectionFilter(transactionId)
  );

  if (!payment) {
    throw new Error("Payment record not found.");
  }

  // Verify amount and currency against our own record.

  const validatedAmount = getAmount(
    validationData.amount
  );

  if (
    validatedAmount !== getAmount(payment.amount) ||
    String(validationData.currency || "").toUpperCase() !==
      String(payment.currency || "BDT").toUpperCase()
  ) {
    throw new Error(
      "Payment amount or currency does not match."
    );
  }

  if (
    String(validationData.tran_id) !==
    String(payment.transactionId)
  ) {
    throw new Error("Transaction ID mismatch.");
  }

  // Already completed: idempotent response.

  if (payment.status === "paid") {
    return {
      orderId: payment.orderId,
      alreadyPaid: true,
    };
  }

  if (payment.status !== "pending") {
    throw new Error(
      "This payment is no longer pending."
    );
  }

  const now = new Date();

  // Mark payment paid only if it is still pending.

  const result = await paymentsCollection.updateOne(
    {
      _id: payment._id,
      status: "pending",
    },
    {
      $set: {
        status: "paid",
        valId: String(validationData.val_id || ""),
        bankTransactionId: String(
          validationData.bank_tran_id || ""
        ),
        cardType: String(
          validationData.card_type || ""
        ),
        validatedAt: now,
        updatedAt: now,
      },
    }
  );

  if (!result.modifiedCount) {
    const latestPayment = await paymentsCollection.findOne({
      _id: payment._id,
    });

    if (latestPayment?.status === "paid") {
      return {
        orderId: payment.orderId,
        alreadyPaid: true,
      };
    }

    throw new Error(
      "Payment status changed. Please contact support."
    );
  }

  await ordersCollection.updateOne(
    {
      _id: toObjectId(payment.orderId),
      paymentStatus: "unpaid",
    },
    {
      $set: {
        paymentStatus: "paid",
        status: "confirmed",
        paidAt: now,
        updatedAt: now,
        transactionId,
      },
    }
  );

  return {
    orderId: payment.orderId,
    alreadyPaid: false,
  };
}

// ============================================
// PAYMENT FAILURE / CANCELLATION
// ============================================

async function failPayment(transactionId, status) {
  const payment = await paymentsCollection.findOne(
    getPaymentCollectionFilter(transactionId)
  );

  if (!payment) {
    return null;
  }

  if (payment.status === "paid") {
    throw new Error(
      "A completed payment cannot be marked as failed."
    );
  }

  const nextStatus =
    status === "cancelled" ? "cancelled" : "failed";

  const result = await paymentsCollection.updateOne(
    {
      _id: payment._id,
      status: "pending",
    },
    {
      $set: {
        status: nextStatus,
        updatedAt: new Date(),
      },
    }
  );

  if (result.modifiedCount) {
    const updatedPayment = await paymentsCollection.findOne({
      _id: payment._id,
    });

    await restoreReservedStock(updatedPayment);
  }

  return payment;
}

// ============================================
// BUYER: CREATE ORDER & INITIALIZE PAYMENT
// ============================================

app.post(
  "/api/v1/orders",
  requireBuyer,
  async (req, res) => {
    let reservedBatchId = null;
    let reservedQuantity = 0;
    let insertedOrderId = null;
    let insertedPaymentId = null;

    try {
      if (!SSL_STORE_ID || !SSL_STORE_PASSWORD) {
        return sendError(
          res,
          503,
          "Payment gateway is not configured yet."
        );
      }

      const { batchId, quantityKg } = req.body || {};

      if (!validObjectId(batchId)) {
        return sendError(res, 400, "Invalid batch ID.");
      }

      const quantity = Number(quantityKg);

      if (
        !Number.isInteger(quantity) ||
        quantity <= 0
      ) {
        return sendError(
          res,
          400,
          "Quantity must be a positive whole number."
        );
      }

      const batchObjectId = toObjectId(batchId);
      const userId = getUserId(req.currentUser);

      const batch = await batchesCollection.findOne({
        _id: batchObjectId,
        status: "open",
        harvestDate: { $gt: new Date() },
      });

      if (!batch) {
        return sendError(
          res,
          404,
          "This harvest batch is not available."
        );
      }

      if (quantity < Number(batch.minOrderKg || 1)) {
        return sendError(
          res,
          400,
          `Minimum order quantity is ${batch.minOrderKg} kg.`
        );
      }

      const pricePerKg = Number(batch.pricePerKg);
      const deliveryCharge = Number(batch.deliveryCharge || 0);

      const subtotal = getAmount(
        quantity * pricePerKg
      );

      const totalAmount = getAmount(
        subtotal + deliveryCharge
      );

      if (!isValidAmount(totalAmount)) {
        return sendError(
          res,
          400,
          "Invalid order amount."
        );
      }

      const transactionId =
        `KH${Date.now()}${randomUUID().replace(/-/g, "").slice(0, 8)}`;

      // Atomic stock reservation prevents overselling.
      // Only one request can reserve the same available stock.

      const reservation = await batchesCollection.updateOne(
        {
          _id: batchObjectId,
          status: "open",
          harvestDate: { $gt: new Date() },
          availableKg: { $gte: quantity },
        },
        {
          $inc: {
            availableKg: -quantity,
          },
          $set: {
            updatedAt: new Date(),
          },
        }
      );

      if (!reservation.modifiedCount) {
        return sendError(
          res,
          409,
          "Not enough stock available. Please refresh the batch."
        );
      }

      reservedBatchId = batchObjectId;
      reservedQuantity = quantity;

      const now = new Date();

      const order = {
        batchId: String(batchObjectId),
        batchTitle: batch.title || "",
        cropName: batch.cropName || "",
        image: batch.image || "",

        userId,
        buyerName: req.currentUser.name || "",
        buyerEmail: req.currentUser.email || "",
        buyerPhone: req.currentUser.phone || "",
        deliveryAddress: req.currentUser.address || "",
        district: req.currentUser.district || "",

        operatorId: batch.operatorId,
        operatorName: batch.operatorName || "",
        farmName: batch.farmName || "",

        quantityKg: quantity,
        pricePerKg,
        subtotal,
        deliveryCharge,
        totalAmount,

        status: "pending",
        paymentStatus: "unpaid",
        transactionId,

        createdAt: now,
        updatedAt: now,
      };

      const orderResult = await ordersCollection.insertOne(order);

      insertedOrderId = orderResult.insertedId;

      const payment = {
        orderId: String(orderResult.insertedId),
        batchId: String(batchObjectId),
        userId,
        transactionId,

        amount: totalAmount,
        currency: "BDT",
        quantityKg: quantity,

        status: "pending",
        stockRestored: false,

        createdAt: now,
        updatedAt: now,
      };

      const paymentResult = await paymentsCollection.insertOne(payment);

      insertedPaymentId = paymentResult.insertedId;

      // Initialize SSLCommerz checkout.

      const formData = new URLSearchParams({
        store_id: SSL_STORE_ID,
        store_passwd: SSL_STORE_PASSWORD,

        total_amount: totalAmount.toFixed(2),
        currency: "BDT",
        tran_id: transactionId,

        success_url:
          `${API_URL}/api/v1/payments/sslcommerz/success`,

        fail_url:
          `${API_URL}/api/v1/payments/sslcommerz/fail`,

        cancel_url:
          `${API_URL}/api/v1/payments/sslcommerz/cancel`,

        ipn_url:
          `${API_URL}/api/v1/payments/sslcommerz/ipn`,

        cus_name: String(
          req.currentUser.name || "KrishiHaat Customer"
        ).slice(0, 50),

        cus_email: String(
          req.currentUser.email || "customer@example.com"
        ).slice(0, 100),

        cus_add1: String(
          req.currentUser.address || "Bangladesh"
        ).slice(0, 100),

        cus_city: String(
          req.currentUser.district || "Dhaka"
        ).slice(0, 50),

        cus_country: "Bangladesh",

        cus_phone: String(
          req.currentUser.phone || "01700000000"
        ).slice(0, 20),

        shipping_method: "NO",
        product_name: String(
          batch.cropName || batch.title
        ).slice(0, 100),

        product_category: "Agriculture",
        product_profile: "general",

        num_of_item: "1",
      });

      const gatewayResponse = await fetch(
        SSL_INIT_URL,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: formData,
          signal: AbortSignal.timeout(20000),
        }
      );

      if (!gatewayResponse.ok) {
        throw new Error(
          "SSLCommerz initialization failed."
        );
      }

      const gatewayData = await gatewayResponse.json();

      if (
        gatewayData.status !== "SUCCESS" ||
        !gatewayData.GatewayPageURL
      ) {
        throw new Error(
          gatewayData.failedreason ||
          "Unable to initialize payment gateway."
        );
      }

      await paymentsCollection.updateOne(
        { _id: paymentResult.insertedId },
        {
          $set: {
            sessionKey: gatewayData.sessionkey || "",
            gatewayUrl: gatewayData.GatewayPageURL,
            updatedAt: new Date(),
          },
        }
      );

      return res.status(201).json({
        success: true,
        message: "Order created. Complete payment to confirm.",
        data: {
          orderId: String(orderResult.insertedId),
          transactionId,
          amount: totalAmount,
          currency: "BDT",
          paymentUrl: gatewayData.GatewayPageURL,
        },
      });
    } catch (error) {
      console.error("Create order/payment error:", error);

      // Roll back any incomplete order and reservation.

      if (insertedPaymentId) {
        await paymentsCollection.deleteOne({
          _id: insertedPaymentId,
          status: "pending",
        }).catch(() => {});
      }

      if (insertedOrderId) {
        await ordersCollection.deleteOne({
          _id: insertedOrderId,
          paymentStatus: "unpaid",
        }).catch(() => {});
      }

      if (reservedBatchId && reservedQuantity > 0) {
        await batchesCollection.updateOne(
          { _id: reservedBatchId },
          {
            $inc: {
              availableKg: reservedQuantity,
            },
            $set: {
              updatedAt: new Date(),
            },
          }
        ).catch((rollbackError) => {
          console.error(
            "Stock rollback error:",
            rollbackError
          );
        });
      }

      return sendError(
        res,
        502,
        "Unable to initialize payment. Please try again."
      );
    }
  }
);

// ============================================
// SSLCOMMERZ SUCCESS CALLBACK
// ============================================

app.post(
  "/api/v1/payments/sslcommerz/success",
  async (req, res) => {
    const transactionId = String(
      req.body.tran_id || ""
    );

    try {
      if (!transactionId || !req.body.val_id) {
        return res.redirect(
          getFrontendPaymentUrl("failed")
        );
      }

      const validationData =
        await validateSSLCommerzPayment(
          String(req.body.val_id)
        );

      if (
        String(validationData.tran_id) !== transactionId
      ) {
        throw new Error("Transaction ID mismatch.");
      }

      const result = await completePayment(validationData);

      return res.redirect(
        getFrontendPaymentUrl(
          "success",
          result.orderId
        )
      );
    } catch (error) {
      console.error(
        "SSLCommerz success callback error:",
        error
      );

      return res.redirect(
        getFrontendPaymentUrl("failed")
      );
    }
  }
);

// ============================================
// SSLCOMMERZ FAIL CALLBACK
// ============================================

app.post(
  "/api/v1/payments/sslcommerz/fail",
  async (req, res) => {
    try {
      const transactionId = String(
        req.body.tran_id || ""
      );

      if (transactionId) {
        await failPayment(transactionId, "failed");
      }

      return res.redirect(
        getFrontendPaymentUrl("failed")
      );
    } catch (error) {
      console.error("Payment fail callback:", error);

      return res.redirect(
        getFrontendPaymentUrl("failed")
      );
    }
  }
);

// ============================================
// SSLCOMMERZ CANCEL CALLBACK
// ============================================

app.post(
  "/api/v1/payments/sslcommerz/cancel",
  async (req, res) => {
    try {
      const transactionId = String(
        req.body.tran_id || ""
      );

      if (transactionId) {
        await failPayment(transactionId, "cancelled");
      }

      return res.redirect(
        getFrontendPaymentUrl("cancelled")
      );
    } catch (error) {
      console.error("Payment cancel callback:", error);

      return res.redirect(
        getFrontendPaymentUrl("cancelled")
      );
    }
  }
);

// ============================================
// SSLCOMMERZ IPN CALLBACK
// ============================================

app.post(
  "/api/v1/payments/sslcommerz/ipn",
  async (req, res) => {
    try {
      const transactionId = String(
        req.body.tran_id || ""
      );

      if (
        !transactionId ||
        !req.body.val_id
      ) {
        return res.status(400).send("Invalid IPN data.");
      }

      const validationData =
        await validateSSLCommerzPayment(
          String(req.body.val_id)
        );

      if (
        String(validationData.tran_id) !== transactionId
      ) {
        return res.status(400).send("Transaction mismatch.");
      }

      await completePayment(validationData);

      return res.status(200).send("IPN processed.");
    } catch (error) {
      console.error("SSLCommerz IPN error:", error);

      return res.status(400).send(
        "IPN validation failed."
      );
    }
  }
);

// ============================================
// BUYER: MY ORDERS
// ============================================

app.get(
  "/api/v1/orders/my",
  requireBuyer,
  async (req, res) => {
    try {
      const page = getPage(req.query.page);
      const limit = getLimit(req.query.limit, 10);

      const filter = {
        userId: getUserId(req.currentUser),
      };

      if (req.query.status) {
        filter.status = String(req.query.status);
      }

      if (req.query.paymentStatus) {
        filter.paymentStatus = String(
          req.query.paymentStatus
        );
      }

      const total = await ordersCollection.countDocuments(filter);

      const orders = await ordersCollection
        .find(filter)
        .sort({ createdAt: -1 })
        .skip((page - 1) * limit)
        .limit(limit)
        .toArray();

      return res.json({
        success: true,
        data: {
          orders,
          pagination: getPagination(page, limit, total),
        },
      });
    } catch (error) {
      console.error("My orders error:", error);
      return sendError(res, 500, "Unable to load your orders.");
    }
  }
);

// ============================================
// BUYER: SINGLE ORDER DETAILS
// ============================================

app.get(
  "/api/v1/orders/:id",
  requireBuyer,
  async (req, res) => {
    try {
      if (!validObjectId(req.params.id)) {
        return sendError(res, 400, "Invalid order ID.");
      }

      const order = await ordersCollection.findOne({
        _id: toObjectId(req.params.id),
        userId: getUserId(req.currentUser),
      });

      if (!order) {
        return sendError(res, 404, "Order not found.");
      }

      const payment = await paymentsCollection.findOne(
        { transactionId: order.transactionId },
        {
          projection: {
            transactionId: 1,
            amount: 1,
            currency: 1,
            status: 1,
            bankTransactionId: 1,
            cardType: 1,
            createdAt: 1,
            validatedAt: 1,
          },
        }
      );

      return res.json({
        success: true,
        data: {
          order,
          payment,
        },
      });
    } catch (error) {
      console.error("Order details error:", error);
      return sendError(res, 500, "Unable to load order details.");
    }
  }
);

// ============================================
// BUYER: CANCEL UNPAID ORDER
// ============================================

app.patch(
  "/api/v1/orders/:id/cancel",
  requireBuyer,
  async (req, res) => {
    try {
      if (!validObjectId(req.params.id)) {
        return sendError(res, 400, "Invalid order ID.");
      }

      const orderId = toObjectId(req.params.id);
      const userId = getUserId(req.currentUser);

      const order = await ordersCollection.findOne({
        _id: orderId,
        userId,
      });

      if (!order) {
        return sendError(res, 404, "Order not found.");
      }

      if (
        order.paymentStatus !== "unpaid" ||
        order.status !== "pending"
      ) {
        return sendError(
          res,
          400,
          "Only unpaid pending orders can be cancelled."
        );
      }

      const payment = await paymentsCollection.findOne({
        transactionId: order.transactionId,
      });

      if (!payment) {
        return sendError(
          res,
          404,
          "Payment record not found."
        );
      }

      const result = await paymentsCollection.updateOne(
        {
          _id: payment._id,
          status: "pending",
        },
        {
          $set: {
            status: "cancelled",
            updatedAt: new Date(),
          },
        }
      );

      if (!result.modifiedCount) {
        return sendError(
          res,
          409,
          "Payment is no longer pending."
        );
      }

      const updatedPayment = await paymentsCollection.findOne({
        _id: payment._id,
      });

      await restoreReservedStock(updatedPayment);

      return res.json({
        success: true,
        message: "Unpaid order cancelled successfully.",
      });
    } catch (error) {
      console.error("Cancel order error:", error);
      return sendError(res, 500, "Unable to cancel order.");
    }
  }
);

// ============================================
// PAYMENT STATUS LOOKUP
// ============================================

app.get(
  "/api/v1/payments/:transactionId",
  (req, res, next) => {
    if (req.params.transactionId === "admin") {
      return next("route");
    }
    next();
  },
  requireAuth,

  async (req, res) => {
    try {
      const payment = await paymentsCollection.findOne(
        getPaymentCollectionFilter(
          req.params.transactionId
        ),
        {
          projection: {
            transactionId: 1,
            amount: 1,
            currency: 1,
            status: 1,
            createdAt: 1,
            validatedAt: 1,
          },
        }
      );

      if (!payment) {
        return sendError(res, 404, "Payment not found.");
      }

      if (
        payment.userId !== getUserId(req.currentUser) &&
        req.currentUser.role !== "admin"
      ) {
        return sendError(
          res,
          403,
          "You cannot access this payment."
        );
      }

      return res.json({
        success: true,
        data: { payment },
      });
    } catch (error) {
      console.error("Payment lookup error:", error);
      return sendError(res, 500, "Unable to load payment.");
    }
  }
);

// ============================================
// PART 3 END
// NEXT: PART 4 — ADMIN, AI & SERVER STARTUP
// ============================================

// ============================================
// KRISHIHAAT BACKEND
// PART 4 OF 4
// ADMIN, OPERATOR, AI, DATABASE & STARTUP
// ============================================


// ============================================
// HEALTH CHECK
// ============================================

app.get("/api/health", (req, res) => {
  return res.json({
    success: true,
    message: "KrishiHaat API is running.",
    timestamp: new Date().toISOString(),
    environment: process.env.NODE_ENV || "development",
  });
});


// ============================================
// ADMIN DASHBOARD STATISTICS
// ============================================

app.get(

 [
  "/api/v1/admin/dashboard",
  "/api/v1/users/admin/stats"
],
  requireAdmin,
  async (req, res) => {
    try {
      const [
        totalUsers,
        totalBuyers,
        totalOperators,
        pendingOperators,
        verifiedOperators,
        totalCrops,
        totalBatches,
        openBatches,
        totalOrders,
        pendingOrders,
        paidOrders,
        cancelledOrders,
        totalPayments,
        paidPayments,
        recentOrders,
        revenueResult,
      ] = await Promise.all([
        usersCollection.countDocuments(),

        usersCollection.countDocuments({
          role: "buyer",
        }),

        usersCollection.countDocuments({
          role: "operator",
        }),

        usersCollection.countDocuments({
          role: "operator",
          isVerified: false,
        }),

        usersCollection.countDocuments({
          role: "operator",
          isVerified: true,
        }),

        cropsCollection.countDocuments(),

        batchesCollection.countDocuments(),

        batchesCollection.countDocuments({
          status: "open",
        }),

        ordersCollection.countDocuments(),

        ordersCollection.countDocuments({
          status: "pending",
        }),

        ordersCollection.countDocuments({
          paymentStatus: "paid",
        }),

        ordersCollection.countDocuments({
          status: "cancelled",
        }),

        paymentsCollection.countDocuments(),

        paymentsCollection.countDocuments({
          status: "paid",
        }),

        ordersCollection
          .find({})
          .sort({ createdAt: -1 })
          .limit(8)
          .toArray(),

        ordersCollection
          .aggregate([
            {
              $match: {
                paymentStatus: "paid",
              },
            },
            {
              $group: {
                _id: null,
                totalRevenue: {
                  $sum: "$totalAmount",
                },
              },
            },
          ])
          .toArray(),
      ]);

      return res.json({
        success: true,
        data: {
          overview: {
            totalUsers,
            totalBuyers,
            totalOperators,
            pendingOperators,
            verifiedOperators,
            totalCrops,
            totalBatches,
            openBatches,
            totalOrders,
            pendingOrders,
            paidOrders,
            cancelledOrders,
            totalPayments,
            paidPayments,
            totalRevenue: getAmount(
              revenueResult[0]?.totalRevenue || 0
            ),
          },
          recentOrders,
        },
      });
    } catch (error) {
      console.error("Admin dashboard error:", error);
      return sendError(
        res,
        500,
        "Unable to load admin dashboard."
      );
    }
  }
);


// ============================================
// ADMIN: USER MANAGEMENT
// ============================================

app.get(
  "/api/v1/admin/users",
  requireAdmin,
  async (req, res) => {
    try {
      const page = getPage(req.query.page);
      const limit = getLimit(req.query.limit, 20);

      const filter = {};

      if (req.query.role) {
        filter.role = String(req.query.role);
      }

      if (req.query.verified === "true") {
        filter.isVerified = true;
      }

      if (req.query.verified === "false") {
        filter.isVerified = false;
      }

      if (req.query.search) {
        const search = String(req.query.search).trim();

        if (search.length > 100) {
          return sendError(
            res,
            400,
            "Search query is too long."
          );
        }

        filter.$or = [
          {
            name: {
              $regex: escapeRegex(search),
              $options: "i",
            },
          },
          {
            email: {
              $regex: escapeRegex(search),
              $options: "i",
            },
          },
          {
            phone: {
              $regex: escapeRegex(search),
              $options: "i",
            },
          },
        ];
      }

      const total = await usersCollection.countDocuments(filter);

      const users = await usersCollection
        .find(filter, {
          projection: {
            password: 0,
            passwordHash: 0,
          },
        })
        .sort({ createdAt: -1 })
        .skip((page - 1) * limit)
        .limit(limit)
        .toArray();

      return res.json({
        success: true,
        data: {
          users,
          pagination: getPagination(page, limit, total),
        },
      });
    } catch (error) {
      console.error("Admin users error:", error);
      return sendError(res, 500, "Unable to load users.");
    }
  }
);


// ============================================
// ADMIN: SINGLE USER DETAILS
// ============================================

app.get(
  "/api/v1/admin/users/:id",
  requireAdmin,
  async (req, res) => {
    try {
      if (!validObjectId(req.params.id)) {
        return sendError(res, 400, "Invalid user ID.");
      }

      const user = await usersCollection.findOne(
        {
          _id: toObjectId(req.params.id),
        },
        {
          projection: {
            password: 0,
            passwordHash: 0,
          },
        }
      );

      if (!user) {
        return sendError(res, 404, "User not found.");
      }

      return res.json({
        success: true,
        data: { user },
      });
    } catch (error) {
      console.error("Admin user details error:", error);
      return sendError(res, 500, "Unable to load user.");
    }
  }
);


// ============================================
// ADMIN: VERIFY / REJECT OPERATOR
// ============================================

app.patch(
  "/api/v1/admin/operators/:id/verification",
  requireAdmin,
  async (req, res) => {
    try {
      if (!validObjectId(req.params.id)) {
        return sendError(res, 400, "Invalid operator ID.");
      }

      const { isVerified } = req.body || {};

      if (typeof isVerified !== "boolean") {
        return sendError(
          res,
          400,
          "isVerified must be true or false."
        );
      }

      const operatorId = toObjectId(req.params.id);

      const operator = await usersCollection.findOne({
        _id: operatorId,
        role: "operator",
      });

      if (!operator) {
        return sendError(
          res,
          404,
          "Operator account not found."
        );
      }

      await usersCollection.updateOne(
        {
          _id: operatorId,
          role: "operator",
        },
        {
          $set: {
            isVerified,
            updatedAt: new Date(),
          },
        }
      );

      return res.json({
        success: true,
        message: isVerified
          ? "Operator verified successfully."
          : "Operator verification revoked.",
      });
    } catch (error) {
      console.error("Operator verification error:", error);
      return sendError(
        res,
        500,
        "Unable to update operator verification."
      );
    }
  }
);


// ============================================
// ADMIN: CHANGE USER ROLE
// ============================================

app.patch(
  "/api/v1/admin/users/:id/role",
  requireAdmin,
  async (req, res) => {
    try {
      if (!validObjectId(req.params.id)) {
        return sendError(res, 400, "Invalid user ID.");
      }

      const { role } = req.body || {};

      const allowedRoles = [
        "buyer",
        "operator",
      ];

      if (!allowedRoles.includes(role)) {
        return sendError(
          res,
          400,
          "Only buyer and operator roles can be assigned here."
        );
      }

      const userId = toObjectId(req.params.id);

      const user = await usersCollection.findOne({
        _id: userId,
      });

      if (!user) {
        return sendError(res, 404, "User not found.");
      }

      if (user.role === "admin") {
        return sendError(
          res,
          403,
          "Admin roles cannot be changed through this endpoint."
        );
      }

      const updates = {
        role,
        updatedAt: new Date(),
      };

      if (role === "operator") {
        updates.isVerified = false;
      }

      await usersCollection.updateOne(
        { _id: userId },
        {
          $set: updates,
        }
      );

      return res.json({
        success: true,
        message: `User role updated to ${role}.`,
      });
    } catch (error) {
      console.error("Change user role error:", error);
      return sendError(res, 500, "Unable to update user role.");
    }
  }
);


// ============================================
// ADMIN: DELETE USER
// ============================================

app.delete(
  "/api/v1/admin/users/:id",
  requireAdmin,
  async (req, res) => {
    try {
      if (!validObjectId(req.params.id)) {
        return sendError(res, 400, "Invalid user ID.");
      }

      const userId = toObjectId(req.params.id);

      const user = await usersCollection.findOne({
        _id: userId,
      });

      if (!user) {
        return sendError(res, 404, "User not found.");
      }

      if (user.role === "admin") {
        return sendError(
          res,
          403,
          "Admin accounts cannot be deleted through this endpoint."
        );
      }

      const userIdString = String(userId);

      const hasActiveOrders = await ordersCollection.findOne({
        userId: userIdString,
        paymentStatus: "paid",
        status: {
          $nin: ["delivered", "cancelled"],
        },
      });

      if (hasActiveOrders) {
        return sendError(
          res,
          409,
          "Cannot delete a user with active paid orders."
        );
      }

      const hasActiveBatches = await batchesCollection.findOne({
        operatorId: userIdString,
        status: "open",
      });

      if (hasActiveBatches) {
        return sendError(
          res,
          409,
          "Close or reassign the operator's active batches first."
        );
      }

      await usersCollection.deleteOne({
        _id: userId,
      });

      return res.json({
        success: true,
        message: "User deleted successfully.",
      });
    } catch (error) {
      console.error("Delete user error:", error);
      return sendError(res, 500, "Unable to delete user.");
    }
  }
);


// ============================================
// ADMIN: ALL ORDERS
// ============================================

app.get(
  "/api/v1/admin/orders",
  requireAdmin,
  async (req, res) => {
    try {
      const page = getPage(req.query.page);
      const limit = getLimit(req.query.limit, 20);

      const filter = {};

      if (req.query.status) {
        filter.status = String(req.query.status);
      }

      if (req.query.paymentStatus) {
        filter.paymentStatus = String(
          req.query.paymentStatus
        );
      }

      const total = await ordersCollection.countDocuments(filter);

      const orders = await ordersCollection
        .find(filter)
        .sort({ createdAt: -1 })
        .skip((page - 1) * limit)
        .limit(limit)
        .toArray();

      return res.json({
        success: true,
        data: {
          orders,
          pagination: getPagination(page, limit, total),
        },
      });
    } catch (error) {
      console.error("Admin orders error:", error);
      return sendError(res, 500, "Unable to load orders.");
    }
  }
);


// ============================================
// ADMIN: ALL TRANSACTIONS
// ============================================

app.get(

  [
  "/api/v1/admin/transactions",
  "/api/v1/payments/admin"
],

  requireAdmin,
  async (req, res) => {
    try {
      const page = getPage(req.query.page);
      const limit = getLimit(req.query.limit, 20);

      const filter = {};

      if (req.query.status) {
        filter.status = String(req.query.status);
      }

      const total = await paymentsCollection.countDocuments(filter);

      const transactions = await paymentsCollection
        .find(filter, {
          projection: {
            sessionKey: 0,
            gatewayUrl: 0,
          },
        })
        .sort({ createdAt: -1 })
        .skip((page - 1) * limit)
        .limit(limit)
        .toArray();

      return res.json({
        success: true,
        data: {
          transactions,
          pagination: getPagination(page, limit, total),
        },
      });
    } catch (error) {
      console.error("Admin transactions error:", error);
      return sendError(
        res,
        500,
        "Unable to load transactions."
      );
    }
  }
);


// ============================================
// ADMIN: REVENUE ANALYTICS
// ============================================

app.get(
  "/api/v1/admin/analytics/revenue",
  requireAdmin,
  async (req, res) => {
    try {
      const revenue = await ordersCollection
        .aggregate([
          {
            $match: {
              paymentStatus: "paid",
            },
          },
          {
            $group: {
              _id: {
                year: {
                  $year: "$paidAt",
                },
                month: {
                  $month: "$paidAt",
                },
              },
              revenue: {
                $sum: "$totalAmount",
              },
              orders: {
                $sum: 1,
              },
            },
          },
          {
            $sort: {
              "_id.year": 1,
              "_id.month": 1,
            },
          },
        ])
        .toArray();

      const orderStatuses = await ordersCollection
        .aggregate([
          {
            $group: {
              _id: "$status",
              count: {
                $sum: 1,
              },
            },
          },
        ])
        .toArray();

      return res.json({
        success: true,
        data: {
          monthlyRevenue: revenue,
          orderStatuses,
        },
      });
    } catch (error) {
      console.error("Revenue analytics error:", error);
      return sendError(
        res,
        500,
        "Unable to load revenue analytics."
      );
    }
  }
);


// ============================================
// OPERATOR: DASHBOARD
// ============================================

app.get(
  "/api/v1/operator/dashboard",
  requireOperator,
  async (req, res) => {
    try {
      const operatorId = getUserId(req.currentUser);

      const [
        totalBatches,
        openBatches,
        totalOrders,
        pendingOrders,
        paidOrders,
        recentBatches,
        recentOrders,
        revenueResult,
      ] = await Promise.all([
        batchesCollection.countDocuments({
          operatorId,
        }),

        batchesCollection.countDocuments({
          operatorId,
          status: "open",
        }),

        ordersCollection.countDocuments({
          operatorId,
        }),

        ordersCollection.countDocuments({
          operatorId,
          status: "pending",
          paymentStatus: "paid",
        }),

        ordersCollection.countDocuments({
          operatorId,
          paymentStatus: "paid",
        }),

        batchesCollection
          .find({ operatorId })
          .sort({ createdAt: -1 })
          .limit(5)
          .toArray(),

        ordersCollection
          .find({ operatorId })
          .sort({ createdAt: -1 })
          .limit(8)
          .toArray(),

        ordersCollection
          .aggregate([
            {
              $match: {
                operatorId,
                paymentStatus: "paid",
              },
            },
            {
              $group: {
                _id: null,
                totalRevenue: {
                  $sum: "$totalAmount",
                },
              },
            },
          ])
          .toArray(),
      ]);

      return res.json({
        success: true,
        data: {
          overview: {
            totalBatches,
            openBatches,
            totalOrders,
            pendingOrders,
            paidOrders,
            totalRevenue: getAmount(
              revenueResult[0]?.totalRevenue || 0
            ),
          },
          recentBatches,
          recentOrders,
        },
      });
    } catch (error) {
      console.error("Operator dashboard error:", error);
      return sendError(
        res,
        500,
        "Unable to load operator dashboard."
      );
    }
  }
);


// ============================================
// OPERATOR: RECEIVED ORDERS
// ============================================

app.get(
  "/api/v1/operator/orders",
  requireOperator,
  async (req, res) => {
    try {
      const page = getPage(req.query.page);
      const limit = getLimit(req.query.limit, 20);

      const filter = {
        operatorId: getUserId(req.currentUser),
      };

      if (req.query.status) {
        filter.status = String(req.query.status);
      }

      const total = await ordersCollection.countDocuments(filter);

      const orders = await ordersCollection
        .find(filter)
        .sort({ createdAt: -1 })
        .skip((page - 1) * limit)
        .limit(limit)
        .toArray();

      return res.json({
        success: true,
        data: {
          orders,
          pagination: getPagination(page, limit, total),
        },
      });
    } catch (error) {
      console.error("Operator orders error:", error);
      return sendError(
        res,
        500,
        "Unable to load operator orders."
      );
    }
  }
);


// ============================================
// OPERATOR: UPDATE ORDER STATUS
// ============================================

app.patch(
  "/api/v1/operator/orders/:id/status",
  requireOperator,
  async (req, res) => {
    try {
      if (!validObjectId(req.params.id)) {
        return sendError(res, 400, "Invalid order ID.");
      }

      const { status } = req.body || {};

      const allowedTransitions = {
        confirmed: ["processing"],
        processing: ["shipped"],
        shipped: ["delivered"],
      };

      const orderId = toObjectId(req.params.id);

      const order = await ordersCollection.findOne({
        _id: orderId,
        operatorId: getUserId(req.currentUser),
      });

      if (!order) {
        return sendError(res, 404, "Order not found.");
      }

      if (order.paymentStatus !== "paid") {
        return sendError(
          res,
          400,
          "Only paid orders can be processed."
        );
      }

      const allowedNext = allowedTransitions[order.status] || [];

      if (!allowedNext.includes(status)) {
        return sendError(
          res,
          400,
          `Cannot change order status from ${order.status} to ${status}.`
        );
      }

      const updateResult = await ordersCollection.updateOne(
        {
          _id: orderId,
          operatorId: getUserId(req.currentUser),
          status: order.status,
          paymentStatus: "paid",
        },
        {
          $set: {
            status,
            updatedAt: new Date(),
            ...(status === "delivered"
              ? { deliveredAt: new Date() }
              : {}),
          },
        }
      );

      if (!updateResult.modifiedCount) {
        return sendError(
          res,
          409,
          "Order status changed. Refresh and try again."
        );
      }

      return res.json({
        success: true,
        message: `Order marked as ${status}.`,
      });
    } catch (error) {
      console.error("Operator update order error:", error);
      return sendError(
        res,
        500,
        "Unable to update order status."
      );
    }
  }
);


// ============================================
// OPERATOR: MY BATCHES
// ============================================

app.get(
  "/api/v1/operator/batches",
  requireOperator,
  async (req, res) => {
    try {
      const page = getPage(req.query.page);
      const limit = getLimit(req.query.limit, 20);

      const filter = {
        operatorId: getUserId(req.currentUser),
      };

      if (req.query.status) {
        filter.status = String(req.query.status);
      }

      const total = await batchesCollection.countDocuments(filter);

      const batches = await batchesCollection
        .find(filter)
        .sort({ createdAt: -1 })
        .skip((page - 1) * limit)
        .limit(limit)
        .toArray();

      return res.json({
        success: true,
        data: {
          batches,
          pagination: getPagination(page, limit, total),
        },
      });
    } catch (error) {
      console.error("Operator batches error:", error);
      return sendError(
        res,
        500,
        "Unable to load operator batches."
      );
    }
  }
);


// ============================================
// GEMINI AI ASSISTANT
// ============================================

app.post(
  "/api/v1/ai/chat",
  requireAuth,
  async (req, res) => {
    try {
      if (!GEMINI_API_KEY) {
        return sendError(
          res,
          503,
          "AI Assistant is currently unavailable. Gemini API key is not configured."
        );
      }

      const { message, history = [] } = req.body || {};

      if (
        typeof message !== "string" ||
        !message.trim() ||
        message.length > 3000
      ) {
        return sendError(
          res,
          400,
          "Message must contain 1 to 3000 characters."
        );
      }

      if (!Array.isArray(history) || history.length > 10) {
        return sendError(
          res,
          400,
          "Conversation history must contain at most 10 messages."
        );
      }

      const contents = [];

      for (const item of history) {
        if (
          !item ||
          !["user", "model"].includes(item.role) ||
          typeof item.text !== "string" ||
          !item.text.trim() ||
          item.text.length > 3000
        ) {
          return sendError(
            res,
            400,
            "Invalid conversation history."
          );
        }

        contents.push({
          role: item.role,
          parts: [
            {
              text: item.text,
            },
          ],
        });
      }

      contents.push({
        role: "user",
        parts: [
          {
            text: message.trim(),
          },
        ],
      });

      const geminiResponse = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}:generateContent?key=${encodeURIComponent(GEMINI_API_KEY)}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            systemInstruction: {
              parts: [
                {
                  text: [
                    "You are KrishiHaat AI Assistant.",
                    "KrishiHaat is a Bangladesh farm-to-home harvest pre-order platform.",
                    "Help users understand seasonal crops, farming, harvest planning,",
                    "agricultural best practices, and how to use the platform.",
                    "Use clear, friendly language.",
                    "Reply in Bangla when the user writes in Bangla.",
                    "Never invent order details, payment status, stock availability,",
                    "or account information.",
                    "You cannot perform transactions or change database records.",
                  ].join(" "),
                },
              ],
            },
            contents,
            generationConfig: {
              temperature: 0.7,
              maxOutputTokens: 1000,
            },
          }),
          signal: AbortSignal.timeout(30000),
        }
      );

      const data = await geminiResponse.json();

      if (!geminiResponse.ok) {
        console.error(
          "Gemini API error:",
          data.error?.message || "Unknown error"
        );

        return sendError(
          res,
          502,
          "AI Assistant could not generate a response."
        );
      }

      const answer = data.candidates?.[0]?.content?.parts
        ?.map((part) => part.text || "")
        .join("")
        .trim();

      if (!answer) {
        return sendError(
          res,
          502,
          "AI Assistant returned an empty response."
        );
      }

      return res.json({
        success: true,
        data: {
          answer,
        },
      });
    } catch (error) {
      console.error("Gemini AI error:", error);

      return sendError(
        res,
        502,
        "AI Assistant is temporarily unavailable."
      );
    }
  }
);


// ============================================
// GOOGLE OAUTH PROVIDER STATUS
// ============================================

app.get(
  "/api/v1/auth/providers",
  (req, res) => {
    return res.json({
      success: true,
      data: {
        emailAndPassword: true,
        google: GOOGLE_ENABLED === true,
      },
    });
  }
);


// ============================================
// MONGODB INDEXES
// ============================================

async function createDatabaseIndexes() {
  try {
    await Promise.all([
      usersCollection.createIndex({
        role: 1,
        isVerified: 1,
      }),

      cropsCollection.createIndex({
        name: 1,
      }),

      cropsCollection.createIndex({
        category: 1,
      }),

      batchesCollection.createIndex({
        status: 1,
        harvestDate: 1,
      }),

      batchesCollection.createIndex({
        operatorId: 1,
        createdAt: -1,
      }),

      batchesCollection.createIndex({
        cropId: 1,
        status: 1,
      }),

      batchesCollection.createIndex({
        district: 1,
        status: 1,
      }),

      ordersCollection.createIndex({
        userId: 1,
        createdAt: -1,
      }),

      ordersCollection.createIndex({
        operatorId: 1,
        createdAt: -1,
      }),

      ordersCollection.createIndex({
        transactionId: 1,
      }),

      ordersCollection.createIndex({
        paymentStatus: 1,
        status: 1,
      }),

      paymentsCollection.createIndex(
        {
          transactionId: 1,
        },
        {
          unique: true,
        }
      ),

      paymentsCollection.createIndex({
        userId: 1,
        createdAt: -1,
      }),

      paymentsCollection.createIndex({
        status: 1,
        createdAt: -1,
      }),
    ]);

    console.log("MongoDB indexes created successfully.");
  } catch (error) {
    console.error("MongoDB index creation error:", error);
    throw error;
  }
}


// ============================================
// GLOBAL ERROR HANDLER
// ============================================

app.use((err, req, res, next) => {
  console.error("Unhandled API error:", err);

  if (res.headersSent) {
    return next(err);
  }

  const statusCode =
    Number.isInteger(err.statusCode) &&
    err.statusCode >= 400 &&
    err.statusCode < 600
      ? err.statusCode
      : 500;

  return res.status(statusCode).json({
    success: false,
    message:
      statusCode === 500
        ? "Internal server error."
        : err.message || "Request failed.",
  });
});


// ============================================
// 404 HANDLER
// ============================================

app.use((req, res) => {
  return res.status(404).json({
    success: false,
    message: "API endpoint not found.",
    path: req.originalUrl,
  });
});


// ============================================
// SERVER STARTUP
// ============================================

async function startServer() {
  try {
    await db.command({
      ping: 1,
    });

    console.log("MongoDB connected successfully.");

    await createDatabaseIndexes();

    const server = app.listen(PORT, "0.0.0.0", () => {
      console.log("-------------------------------------");
      console.log("KrishiHaat Backend Started");
      console.log(`Port: ${PORT}`);
      console.log(`API: ${API_URL}`);
      console.log(`Environment: ${process.env.NODE_ENV || "development"}`);
      console.log("-------------------------------------");
    });

    const shutdown = (signal) => {
      console.log(`${signal} received. Closing server...`);

      server.close(async () => {
        try {
          await db.client.close();
          console.log("MongoDB connection closed.");
          process.exit(0);
        } catch (error) {
          console.error("Shutdown error:", error);
          process.exit(1);
        }
      });
    };

    process.on("SIGINT", () => shutdown("SIGINT"));
    process.on("SIGTERM", () => shutdown("SIGTERM"));

    return server;
  } catch (error) {
    console.error("Server startup failed:", error);
    process.exit(1);
  }
}

startServer();


// ============================================
// KRISHIHAAT BACKEND — END OF PART 4
// ============================================
