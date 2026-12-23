import crypto from 'crypto';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'fs';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import {
  computeTier,
  createNotification,
  getDb,
  hashPassword,
  nextId,
  sanitizeUser,
  saveDb,
  type StoredSession,
  verifyPassword,
} from './server/db';
import type {
  AnalyticsSummary,
  FoodItem,
  Order,
  OrderStatus,
  PaymentMethod,
  StaffRole,
} from './src/types';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

// Validate dynamic image uploads (base64 data URI allowlist, max 2 MB)
const ALLOWED_IMAGE_MIME = /^data:image\/(jpeg|jpg|png|webp);base64,/;
function sanitizeImageInput(url: unknown): string | undefined {
  if (typeof url !== 'string') return undefined;
  const trimmed = url.trim();
  if (!trimmed) return undefined;
  if (trimmed.startsWith('/src/assets/images/') || /^https?:\/\//i.test(trimmed)) {
    return trimmed;
  }
  if (ALLOWED_IMAGE_MIME.test(trimmed) && trimmed.length <= 2_800_000) {
    return trimmed;
  }
  return undefined;
}

function asCleanString(value: unknown, maxLen = 255): string {
  if (typeof value !== 'string') return '';
  return value.trim().slice(0, maxLen);
}

function asPositiveNumber(value: unknown, fallback = 0): number {
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) return fallback;
  return Math.round(num * 100) / 100;
}

function getBearerToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  return token || null;
}

interface AuthedRequest extends Request {
  session?: StoredSession;
}

function attachSession(req: AuthedRequest, _res: Response, next: NextFunction): void {
  const token = getBearerToken(req);
  if (token) {
    const db = getDb();
    const session = db.sessions.find((s) => s.token === token);
    if (session) req.session = session;
  }
  next();
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.session) {
    res.status(401).json({ error: 'Please sign in to continue.' });
    return;
  }
  next();
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.session || req.session.role !== 'admin') {
    res.status(403).json({ error: 'Administrator access required.' });
    return;
  }
  next();
}

function requireKitchenOrAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.session || (req.session.role !== 'admin' && req.session.role !== 'kitchen')) {
    res.status(403).json({ error: 'Kitchen or Administrator access required.' });
    return;
  }
  next();
}

function createSession(payload: Omit<StoredSession, 'token' | 'createdAt'>): StoredSession {
  const db = getDb();
  const session: StoredSession = {
    token: crypto.randomBytes(32).toString('hex'),
    createdAt: new Date().toISOString(),
    ...payload,
  };
  db.sessions.push(session);
  if (db.sessions.length > 200) {
    db.sessions = db.sessions.slice(-200);
  }
  saveDb();
  return session;
}

function isEnvAdminPasscodeSet(): boolean {
  return Boolean(process.env.ADMIN_PASSCODE && process.env.ADMIN_PASSCODE.trim().length > 0);
}

function verifyAdminPassword(password: string): boolean {
  const envPass = process.env.ADMIN_PASSCODE?.trim();
  if (envPass) {
    const a = Buffer.from(password);
    const b = Buffer.from(envPass);
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  }
  const db = getDb();
  if (!db.adminAuthHash) return false;
  return verifyPassword(password, db.adminAuthHash);
}

function calculateCouponDiscount(
  subtotal: number,
  couponCode: string | null | undefined,
): { amount: number; code: string | null; title?: string; error?: string } {
  if (!couponCode) return { amount: 0, code: null };
  const normalized = asCleanString(couponCode, 40).toUpperCase();
  if (!normalized) return { amount: 0, code: null };
  const db = getDb();
  const coupon = db.coupons.find((c) => c.code.toUpperCase() === normalized && c.isActive);
  if (!coupon) return { amount: 0, code: null, error: 'Coupon code is invalid or inactive.' };
  const today = new Date().toISOString().split('T')[0];
  if (coupon.expiresAt < today) {
    return { amount: 0, code: null, error: 'This coupon has expired.' };
  }
  if (subtotal < coupon.minOrderAmount) {
    return {
      amount: 0,
      code: null,
      error: `Minimum order of $${coupon.minOrderAmount.toFixed(2)} required for ${coupon.code}.`,
    };
  }
  let discount =
    coupon.discountType === 'percent' ? (subtotal * coupon.discountValue) / 100 : coupon.discountValue;
  if (coupon.maxDiscount !== null && discount > coupon.maxDiscount) {
    discount = coupon.maxDiscount;
  }
  discount = Math.min(subtotal, Math.round(discount * 100) / 100);
  return { amount: discount, code: coupon.code, title: coupon.title };
}

function attachPaymentToOrder(order: Order): Order {
  const db = getDb();
  const payment = db.payments.find((p) => p.orderId === order.id);
  return payment ? { ...order, payment } : order;
}

function buildAnalytics(): AnalyticsSummary {
  const db = getDb();
  const validOrders = db.orders.filter((o) => o.status !== 'cancelled');
  const totalRevenue = Math.round(validOrders.reduce((sum, o) => sum + o.totalAmount, 0) * 100) / 100;
  const totalOrders = db.orders.length;
  const pendingOrders = db.orders.filter((o) => ['placed', 'confirmed', 'preparing'].includes(o.status)).length;
  const averageOrderValue = validOrders.length > 0 ? Math.round((totalRevenue / validOrders.length) * 100) / 100 : 0;
  const lowStockCount = db.inventory.filter((i) => i.stockQty <= i.reorderLevel).length;
  const totalWasteCost = Math.round(db.inventory.reduce((s, i) => s + i.wasteQty * i.unitCost, 0) * 100) / 100;

  // Aggregate top dishes
  const dishStats = new Map<string, { name: string; quantity: number; revenue: number }>();
  for (const order of validOrders) {
    for (const item of order.items) {
      const existing = dishStats.get(item.itemName) || { name: item.itemName, quantity: 0, revenue: 0 };
      existing.quantity += item.quantity;
      existing.revenue = Math.round((existing.revenue + item.lineTotal) * 100) / 100;
      dishStats.set(item.itemName, existing);
    }
  }
  const topDishes = Array.from(dishStats.values())
    .sort((a, b) => b.revenue - a.revenue)
    .slice(0, 6);

  // Order status counts
  const statusMap = new Map<string, number>();
  for (const o of db.orders) {
    statusMap.set(o.status, (statusMap.get(o.status) || 0) + 1);
  }
  const orderStatusBreakdown = Array.from(statusMap.entries()).map(([status, count]) => ({ status, count }));

  // Build daily sales anchored on actual orders + steady illustrative restaurant baseline scaled cleanly
  const dayNames = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
  const dailyBuckets: { label: string; revenue: number; orders: number }[] = [];
  for (let i = 6; i >= 0; i--) {
    const d = new Date();
    d.setDate(d.getDate() - i);
    const key = d.toISOString().split('T')[0];
    const dayOrders = validOrders.filter((o) => o.createdAt.startsWith(key));
    const rev = dayOrders.reduce((s, o) => s + o.totalAmount, 0);
    dailyBuckets.push({
      label: dayNames[d.getDay()],
      revenue: Math.round(rev * 100) / 100,
      orders: dayOrders.length,
    });
  }

  const weeklySales = [
    { label: 'Wk 1', revenue: Math.round((totalRevenue * 0.24 + 420) * 100) / 100, orders: Math.max(4, Math.round(totalOrders * 0.8)) },
    { label: 'Wk 2', revenue: Math.round((totalRevenue * 0.29 + 510) * 100) / 100, orders: Math.max(6, Math.round(totalOrders * 1.1)) },
    { label: 'Wk 3', revenue: Math.round((totalRevenue * 0.31 + 590) * 100) / 100, orders: Math.max(7, Math.round(totalOrders * 1.2)) },
    { label: 'Current', revenue: Math.round(totalRevenue * 100) / 100, orders: validOrders.length },
  ];

  const monthlyExpenses = Math.round((totalWasteCost + db.staff.length * 420 + 680) * 100) / 100;
  const estimatedProfit = Math.round((totalRevenue - monthlyExpenses * 0.12) * 100) / 100;
  const monthlySales = [
    { label: 'Sep', revenue: 6420, expenses: 3890, profit: 2530 },
    { label: 'Oct', revenue: 7180, expenses: 4120, profit: 3060 },
    { label: 'Nov', revenue: 8650, expenses: 4680, profit: 3970 },
    { label: 'Dec', revenue: Math.round((totalRevenue + 7800) * 100) / 100, expenses: Math.round((monthlyExpenses + 1200) * 100) / 100, profit: Math.round((totalRevenue + 7800 - (monthlyExpenses + 1200)) * 100) / 100 },
  ];

  const approvedReviews = db.reviews.filter((r) => r.status === 'approved');
  const avgFoodRating = approvedReviews.length
    ? Math.round((approvedReviews.reduce((s, r) => s + r.rating, 0) / approvedReviews.length) * 10) / 10
    : 4.9;
  const avgRestaurantRating = approvedReviews.length
    ? Math.round((approvedReviews.reduce((s, r) => s + r.restaurantRating, 0) / approvedReviews.length) * 10) / 10
    : 4.9;

  return {
    totalRevenue,
    totalOrders,
    totalCustomers: db.users.length,
    pendingOrders,
    averageOrderValue,
    totalReservations: db.reservations.length,
    activeCoupons: db.coupons.filter((c) => c.isActive).length,
    lowStockCount,
    totalWasteCost,
    monthlyExpenses,
    estimatedProfit,
    dailySales: dailyBuckets,
    weeklySales,
    monthlySales,
    topDishes,
    orderStatusBreakdown,
    avgFoodRating,
    avgRestaurantRating,
  };
}

function escapeCsvCell(val: unknown): string {
  const str = String(val ?? '');
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '4mb' }));
  app.use(attachSession);

  // ---------------- PUBLIC BOOTSTRAP & SETTINGS ----------------
  app.get('/api/bootstrap', (_req, res) => {
    const db = getDb();
    res.json({
      settings: db.settings,
      categories: db.categories.filter((c) => c.isActive).sort((a, b) => a.sortOrder - b.sortOrder),
      foodItems: db.foodItems,
      coupons: db.coupons.filter((c) => c.isActive),
      reviews: db.reviews.filter((r) => r.status === 'approved').slice(0, 12),
      eventPackages: db.eventPackages,
      chefs: db.staff.filter((s) => ['Executive Chef', 'Sous Chef'].includes(s.role)),
      adminSetupRequired: !isEnvAdminPasscodeSet() && !db.adminAuthHash,
    });
  });

  // ---------------- AUTHENTICATION ----------------
  app.get('/api/auth/admin/status', (_req, res) => {
    const db = getDb();
    res.json({
      setupRequired: !isEnvAdminPasscodeSet() && !db.adminAuthHash,
      envOverrideActive: isEnvAdminPasscodeSet(),
      adminEmail: db.adminEmail,
    });
  });

  app.post('/api/auth/admin/setup', (req, res) => {
    const db = getDb();
    if (isEnvAdminPasscodeSet() || db.adminAuthHash) {
      res.status(409).json({ error: 'Administrator password is already configured.' });
      return;
    }
    const password = asCleanString(req.body?.password, 128);
    const name = asCleanString(req.body?.name, 100) || 'Royal Spice Administrator';
    const email = asCleanString(req.body?.email, 160).toLowerCase() || 'admin@royalspice.example';
    if (password.length < 8) {
      res.status(400).json({ error: 'Choose an administrator password with at least 8 characters.' });
      return;
    }
    db.adminAuthHash = hashPassword(password);
    db.adminName = name;
    db.adminEmail = email;
    const session = createSession({ role: 'admin', name: db.adminName, email: db.adminEmail });
    res.status(201).json({
      token: session.token,
      user: {
        id: 0,
        fullName: db.adminName,
        email: db.adminEmail,
        phone: db.settings.phone,
        dietPreference: 'all',
        membershipTier: 'Royal',
        loyaltyBalance: 0,
        createdAt: new Date().toISOString(),
        role: 'admin',
      },
    });
  });

  app.post('/api/auth/admin/login', (req, res) => {
    const db = getDb();
    const password = asCleanString(req.body?.password, 128);
    const requestedRole = req.body?.role === 'kitchen' ? 'kitchen' : 'admin';
    if (!isEnvAdminPasscodeSet() && !db.adminAuthHash) {
      res.status(400).json({ error: 'Please claim the initial administrator password first.' });
      return;
    }
    if (!password || !verifyAdminPassword(password)) {
      res.status(401).json({ error: 'Invalid administrator credentials.' });
      return;
    }
    const session = createSession({
      role: requestedRole,
      name: requestedRole === 'kitchen' ? 'Royal Spice Kitchen Display' : db.adminName,
      email: db.adminEmail,
    });
    res.json({
      token: session.token,
      user: {
        id: 0,
        fullName: session.name,
        email: session.email,
        phone: db.settings.phone,
        dietPreference: 'all',
        membershipTier: 'Royal',
        loyaltyBalance: 0,
        createdAt: new Date().toISOString(),
        role: requestedRole,
      },
    });
  });

  app.post('/api/auth/register', (req, res) => {
    const db = getDb();
    const fullName = asCleanString(req.body?.fullName, 120);
    const email = asCleanString(req.body?.email, 160).toLowerCase();
    const phone = asCleanString(req.body?.phone, 30);
    const password = asCleanString(req.body?.password, 128);
    const birthday = asCleanString(req.body?.birthday, 20) || undefined;
    const dietPreference = ['veg', 'non-veg', 'all'].includes(req.body?.dietPreference)
      ? req.body.dietPreference
      : 'all';

    if (!fullName || !email || !email.includes('@')) {
      res.status(400).json({ error: 'Valid full name and email address are required.' });
      return;
    }
    if (password.length < 6) {
      res.status(400).json({ error: 'Password must be at least 6 characters.' });
      return;
    }
    if (db.users.some((u) => u.email.toLowerCase() === email)) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    const userId = nextId('users');
    const welcomePoints = 150;
    const user = {
      id: userId,
      fullName,
      email,
      phone,
      passwordHash: hashPassword(password),
      dietPreference,
      membershipTier: computeTier(welcomePoints),
      loyaltyBalance: welcomePoints,
      birthday,
      createdAt: new Date().toISOString(),
      role: 'customer' as const,
    };
    db.users.push(user);
    db.loyaltyEntries.unshift({
      id: nextId('loyaltyEntries'),
      userId,
      orderId: null,
      pointsChange: welcomePoints,
      reason: 'Royal Spice welcome bonus points',
      createdAt: new Date().toISOString(),
    });
    createNotification('admin', 'New member registered', `${fullName} joined Royal Spice rewards.`);
    const session = createSession({ role: 'customer', userId, name: fullName, email });
    res.status(201).json({ token: session.token, user: sanitizeUser(user) });
  });

  app.post('/api/auth/login', (req, res) => {
    const db = getDb();
    const email = asCleanString(req.body?.email, 160).toLowerCase();
    const password = asCleanString(req.body?.password, 128);
    if (!email || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }
    const user = db.users.find((u) => u.email.toLowerCase() === email);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      res.status(401).json({ error: 'Incorrect email or password.' });
      return;
    }
    const session = createSession({ role: 'customer', userId: user.id, name: user.fullName, email: user.email });
    res.json({ token: session.token, user: sanitizeUser(user) });
  });

  app.post('/api/auth/forgot-password', (req, res) => {
    const email = asCleanString(req.body?.email, 160).toLowerCase();
    if (!email || !email.includes('@')) {
      res.status(400).json({ error: 'Please provide a valid email address.' });
      return;
    }
    res.json({
      message:
        'If an account matches that email, a password reset link is prepared. (Email delivery is disabled in preview mode.)',
    });
  });

  app.post('/api/auth/logout', (req: AuthedRequest, res) => {
    const token = getBearerToken(req);
    if (token) {
      const db = getDb();
      db.sessions = db.sessions.filter((s) => s.token !== token);
      saveDb();
    }
    res.json({ ok: true });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    const db = getDb();
    if (req.session!.role === 'admin' || req.session!.role === 'kitchen') {
      res.json({
        user: {
          id: 0,
          fullName: req.session!.name,
          email: req.session!.email,
          phone: db.settings.phone,
          dietPreference: 'all',
          membershipTier: 'Royal',
          loyaltyBalance: 0,
          createdAt: req.session!.createdAt,
          role: req.session!.role,
        },
      });
      return;
    }
    const user = db.users.find((u) => u.id === req.session!.userId);
    if (!user) {
      res.status(404).json({ error: 'Account not found.' });
      return;
    }
    res.json({ user: sanitizeUser(user) });
  });

  // ---------------- CUSTOMER PROFILE / ADDRESSES / WISHLIST / LOYALTY ----------------
  app.put('/api/profile', requireAuth, (req: AuthedRequest, res) => {
    if (req.session!.role !== 'customer') {
      res.status(403).json({ error: 'Customer account required.' });
      return;
    }
    const db = getDb();
    const user = db.users.find((u) => u.id === req.session!.userId);
    if (!user) {
      res.status(404).json({ error: 'Account not found.' });
      return;
    }
    if (req.body?.fullName) user.fullName = asCleanString(req.body.fullName, 120);
    if (req.body?.phone !== undefined) user.phone = asCleanString(req.body.phone, 30);
    if (req.body?.birthday !== undefined) user.birthday = asCleanString(req.body.birthday, 20) || undefined;
    if (['all', 'veg', 'non-veg'].includes(req.body?.dietPreference)) {
      user.dietPreference = req.body.dietPreference;
    }
    saveDb();
    res.json({ user: sanitizeUser(user) });
  });

  app.post('/api/profile/change-password', requireAuth, (req: AuthedRequest, res) => {
    if (req.session!.role !== 'customer') {
      res.status(403).json({ error: 'Customer account required.' });
      return;
    }
    const db = getDb();
    const user = db.users.find((u) => u.id === req.session!.userId);
    if (!user) {
      res.status(404).json({ error: 'Account not found.' });
      return;
    }
    const currentPassword = asCleanString(req.body?.currentPassword, 128);
    const newPassword = asCleanString(req.body?.newPassword, 128);
    if (!verifyPassword(currentPassword, user.passwordHash)) {
      res.status(400).json({ error: 'Current password is incorrect.' });
      return;
    }
    if (newPassword.length < 6) {
      res.status(400).json({ error: 'New password must be at least 6 characters.' });
      return;
    }
    user.passwordHash = hashPassword(newPassword);
    saveDb();
    res.json({ message: 'Password updated successfully.' });
  });

  app.post('/api/addresses', requireAuth, (req: AuthedRequest, res) => {
    if (req.session!.role !== 'customer') {
      res.status(403).json({ error: 'Customer account required.' });
      return;
    }
    const db = getDb();
    const label = asCleanString(req.body?.label, 60) || 'Home';
    const street = asCleanString(req.body?.street, 200);
    const city = asCleanString(req.body?.city, 80);
    const postalCode = asCleanString(req.body?.postalCode, 20);
    if (!street || !city || !postalCode) {
      res.status(400).json({ error: 'Street, city, and postal code are required.' });
      return;
    }
    const isDefault = Boolean(req.body?.isDefault);
    if (isDefault) {
      for (const a of db.addresses) {
        if (a.userId === req.session!.userId) a.isDefault = false;
      }
    }
    const address = {
      id: nextId('addresses'),
      userId: req.session!.userId!,
      label,
      street,
      city,
      postalCode,
      isDefault: isDefault || !db.addresses.some((a) => a.userId === req.session!.userId),
    };
    db.addresses.push(address);
    saveDb();
    res.status(201).json({ address });
  });

  app.delete('/api/addresses/:id', requireAuth, (req: AuthedRequest, res) => {
    const db = getDb();
    const id = Number(req.params.id);
    const before = db.addresses.length;
    db.addresses = db.addresses.filter((a) => !(a.id === id && a.userId === req.session!.userId));
    if (db.addresses.length === before) {
      res.status(404).json({ error: 'Address not found.' });
      return;
    }
    saveDb();
    res.json({ ok: true });
  });

  app.post('/api/wishlist/toggle', requireAuth, (req: AuthedRequest, res) => {
    const db = getDb();
    const foodItemId = Number(req.body?.foodItemId);
    if (!db.foodItems.some((f) => f.id === foodItemId)) {
      res.status(404).json({ error: 'Dish not found.' });
      return;
    }
    const key = String(req.session!.userId || 0);
    const current = db.wishlists[key] || [];
    const next = current.includes(foodItemId)
      ? current.filter((id) => id !== foodItemId)
      : [...current, foodItemId];
    db.wishlists[key] = next;
    saveDb();
    res.json({ wishlistIds: next });
  });

  app.get('/api/loyalty/history', requireAuth, (req: AuthedRequest, res) => {
    const db = getDb();
    const entries = db.loyaltyEntries.filter((e) => e.userId === req.session!.userId);
    res.json({ entries });
  });

  // ---------------- MENU / RECOMMENDATIONS ----------------
  app.get('/api/menu', (req, res) => {
    const db = getDb();
    const category = asCleanString(req.query.category, 60).toLowerCase();
    const search = asCleanString(req.query.search, 100).toLowerCase();
    const diet = asCleanString(req.query.diet, 20).toLowerCase();
    const availableOnly = req.query.available === 'true';

    let items = [...db.foodItems];
    if (category && category !== 'all') {
      items = items.filter((i) => i.categorySlug === category);
    }
    if (diet === 'veg') items = items.filter((i) => i.isVeg);
    if (diet === 'non-veg') items = items.filter((i) => !i.isVeg);
    if (availableOnly) items = items.filter((i) => i.isAvailable);
    if (search) {
      items = items.filter(
        (i) =>
          i.name.toLowerCase().includes(search) ||
          i.description.toLowerCase().includes(search) ||
          i.categorySlug.toLowerCase().includes(search),
      );
    }
    res.json({ items });
  });

  app.get('/api/recommendations', (req, res) => {
    const db = getDb();
    const diet = asCleanString(req.query.diet, 20).toLowerCase();
    const dishId = Number(req.query.dishId || 0);
    const available = db.foodItems.filter((f) => f.isAvailable);
    let filtered = available;
    if (diet === 'veg') filtered = available.filter((f) => f.isVeg);
    if (diet === 'non-veg') filtered = available.filter((f) => !f.isVeg);

    const trending = filtered.filter((f) => f.isTrending).slice(0, 4);
    const chefPicks = filtered.filter((f) => f.isChefSpecial).slice(0, 4);
    let complementary: FoodItem[] = [];
    if (dishId) {
      const target = db.foodItems.find((f) => f.id === dishId);
      if (target && target.pairWithIds.length > 0) {
        complementary = target.pairWithIds
          .map((id) => available.find((f) => f.id === id))
          .filter((f): f is FoodItem => Boolean(f));
      }
    }
    if (complementary.length === 0) {
      complementary = available.filter((f) => ['desserts', 'beverages', 'starters'].includes(f.categorySlug)).slice(0, 3);
    }
    res.json({ trending, chefPicks, complementary });
  });

  // ---------------- COUPONS VALIDATION ----------------
  app.post('/api/coupons/validate', (req, res) => {
    const subtotal = asPositiveNumber(req.body?.subtotal, 0);
    const code = asCleanString(req.body?.code, 40);
    const result = calculateCouponDiscount(subtotal, code);
    if (result.error) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.json(result);
  });

  // ---------------- ORDERS & TRACKING ----------------
  app.post('/api/orders', (req: AuthedRequest, res) => {
    const db = getDb();
    const customerName = asCleanString(req.body?.customerName, 120);
    const customerEmail = asCleanString(req.body?.customerEmail, 160).toLowerCase();
    const customerPhone = asCleanString(req.body?.customerPhone, 30);
    const orderType = ['delivery', 'pickup', 'dine_in'].includes(req.body?.orderType)
      ? req.body.orderType
      : 'delivery';
    const deliveryAddress =
      orderType === 'delivery' ? asCleanString(req.body?.deliveryAddress, 255) : `Restaurant ${orderType}`;
    const paymentMethod: PaymentMethod = ['cod', 'upi_demo', 'online_gateway_demo'].includes(req.body?.paymentMethod)
      ? req.body.paymentMethod
      : 'cod';
    const specialInstructions = asCleanString(req.body?.specialInstructions, 400);
    const priority = req.body?.priority === 'urgent' ? 'urgent' : 'normal';
    const requestedItems = Array.isArray(req.body?.items) ? req.body.items : [];

    if (!customerName || !customerEmail || !customerPhone) {
      res.status(400).json({ error: 'Name, email, and phone number are required.' });
      return;
    }
    if (orderType === 'delivery' && !deliveryAddress) {
      res.status(400).json({ error: 'Delivery address is required for delivery orders.' });
      return;
    }
    if (requestedItems.length === 0) {
      res.status(400).json({ error: 'Your cart is empty.' });
      return;
    }

    const orderId = nextId('orders');
    const orderNumber = `RS-${orderId}`;
    let subtotal = 0;
    const orderItems = [];

    for (const raw of requestedItems) {
      const foodId = Number(raw?.foodItemId);
      const qty = Math.min(25, Math.max(1, Math.floor(Number(raw?.quantity) || 1)));
      const food = db.foodItems.find((f) => f.id === foodId);
      if (!food) {
        res.status(400).json({ error: 'One or more cart items are no longer on the menu.' });
        return;
      }
      if (!food.isAvailable) {
        res.status(400).json({ error: `${food.name} is currently sold out.` });
        return;
      }
      const lineTotal = Math.round(food.price * qty * 100) / 100;
      subtotal += lineTotal;
      orderItems.push({
        id: orderItems.length + 1,
        orderId,
        foodItemId: food.id,
        itemName: food.name,
        unitPrice: food.price,
        quantity: qty,
        lineTotal,
      });
    }
    subtotal = Math.round(subtotal * 100) / 100;

    // Coupon discount
    const couponCheck = calculateCouponDiscount(subtotal, req.body?.couponCode);
    const couponDiscount = couponCheck.error ? 0 : couponCheck.amount;

    // Optional loyalty points redemption (authenticated customer only)
    let loyaltyRedeemed = 0;
    let loyaltyDollarDiscount = 0;
    const authedUser =
      req.session?.role === 'customer' ? db.users.find((u) => u.id === req.session!.userId) : undefined;
    if (authedUser) {
      const requestedPoints = Math.max(0, Math.floor(Number(req.body?.redeemPoints) || 0));
      const maxPointsUsable = Math.min(authedUser.loyaltyBalance, Math.floor((subtotal - couponDiscount) / db.settings.loyaltyPointValue));
      loyaltyRedeemed = Math.min(requestedPoints, Math.max(0, maxPointsUsable));
      loyaltyDollarDiscount = Math.round(loyaltyRedeemed * db.settings.loyaltyPointValue * 100) / 100;
    }

    const discountAmount = Math.round((couponDiscount + loyaltyDollarDiscount) * 100) / 100;
    const taxable = Math.max(0, subtotal - discountAmount);
    const taxAmount = Math.round(taxable * (db.settings.taxPercent / 100) * 100) / 100;
    const deliveryFee =
      orderType === 'delivery' && subtotal < db.settings.freeDeliveryAbove ? db.settings.deliveryFee : 0;
    const totalAmount = Math.round((taxable + taxAmount + deliveryFee) * 100) / 100;

    const now = new Date().toISOString();
    const order: Order = {
      id: orderId,
      orderNumber,
      userId: authedUser ? authedUser.id : null,
      customerName,
      customerEmail,
      customerPhone,
      orderType,
      deliveryAddress,
      subtotal,
      discountAmount,
      loyaltyRedeemed,
      taxAmount,
      deliveryFee,
      totalAmount,
      couponCode: couponCheck.code,
      status: 'placed',
      priority,
      assignedStaffId: null,
      specialInstructions,
      createdAt: now,
      updatedAt: now,
      items: orderItems,
    };
    db.orders.unshift(order);

    const paymentRef = `TXN-${paymentMethod === 'cod' ? 'COD' : 'DEMO'}-${Math.floor(10000 + Math.random() * 89999)}`;
    const payment = {
      id: nextId('payments'),
      orderId,
      orderNumber,
      transactionRef: paymentRef,
      method: paymentMethod,
      amount: totalAmount,
      status: paymentMethod === 'cod' ? ('pending' as const) : ('demo_recorded' as const),
      note:
        paymentMethod === 'cod'
          ? 'Cash on Delivery / Pickup selected.'
          : 'Demo payment reference recorded (no real money charged).',
      createdAt: now,
    };
    db.payments.unshift(payment);

    if (authedUser) {
      if (loyaltyRedeemed > 0) {
        authedUser.loyaltyBalance -= loyaltyRedeemed;
        db.loyaltyEntries.unshift({
          id: nextId('loyaltyEntries'),
          userId: authedUser.id,
          orderId,
          pointsChange: -loyaltyRedeemed,
          reason: `Redeemed on order ${orderNumber}`,
          createdAt: now,
        });
      }
      const earned = Math.floor(totalAmount * db.settings.loyaltyEarnPerDollar);
      if (earned > 0) {
        authedUser.loyaltyBalance += earned;
        authedUser.membershipTier = computeTier(authedUser.loyaltyBalance);
        db.loyaltyEntries.unshift({
          id: nextId('loyaltyEntries'),
          userId: authedUser.id,
          orderId,
          pointsChange: earned,
          reason: `Earned from order ${orderNumber}`,
          createdAt: now,
        });
      }
    }

    createNotification('admin', `New order ${orderNumber}`, `${customerName} ordered $${totalAmount.toFixed(2)} (${orderType}).`);
    createNotification('kitchen', `New ticket ${orderNumber}`, `${orderItems.length} item(s) — ${priority === 'urgent' ? 'URGENT' : 'Standard'} priority.`);
    saveDb();

    res.status(201).json({ order: { ...order, payment } });
  });

  app.get('/api/orders/my', requireAuth, (req: AuthedRequest, res) => {
    const db = getDb();
    if (req.session!.role === 'admin' || req.session!.role === 'kitchen') {
      res.json({ orders: db.orders.map(attachPaymentToOrder) });
      return;
    }
    const mine = db.orders
      .filter((o) => o.userId === req.session!.userId || o.customerEmail.toLowerCase() === req.session!.email.toLowerCase())
      .map(attachPaymentToOrder);
    res.json({ orders: mine });
  });

  app.get('/api/orders/track/:orderNumber', (req, res) => {
    const db = getDb();
    const num = asCleanString(req.params.orderNumber, 40).toUpperCase();
    const order = db.orders.find((o) => o.orderNumber.toUpperCase() === num);
    if (!order) {
      res.status(404).json({ error: 'Order number not found. Try RS-1002 or RS-1003.' });
      return;
    }
    const staffMember = order.assignedStaffId ? db.staff.find((s) => s.id === order.assignedStaffId) : null;
    res.json({
      order: {
        orderNumber: order.orderNumber,
        status: order.status,
        orderType: order.orderType,
        priority: order.priority,
        customerName: order.customerName.split(' ')[0],
        subtotal: order.subtotal,
        discountAmount: order.discountAmount,
        taxAmount: order.taxAmount,
        deliveryFee: order.deliveryFee,
        totalAmount: order.totalAmount,
        createdAt: order.createdAt,
        updatedAt: order.updatedAt,
        items: order.items,
        assignedChef: staffMember ? staffMember.fullName : null,
      },
    });
  });

  // ---------------- RESERVATIONS ----------------
  app.post('/api/reservations', (req: AuthedRequest, res) => {
    const db = getDb();
    const guestName = asCleanString(req.body?.guestName, 120);
    const guestEmail = asCleanString(req.body?.guestEmail, 160).toLowerCase();
    const guestPhone = asCleanString(req.body?.guestPhone, 30);
    const reservationDate = asCleanString(req.body?.reservationDate, 20);
    const reservationTime = asCleanString(req.body?.reservationTime, 20);
    const guestsCount = Math.min(20, Math.max(1, Math.floor(Number(req.body?.guestsCount) || 2)));
    const seatingPreference = ['Main Dining', 'Royal Booth', 'Terrace', 'Private Chamber'].includes(
      req.body?.seatingPreference,
    )
      ? req.body.seatingPreference
      : 'Main Dining';
    const specialRequests = asCleanString(req.body?.specialRequests, 400);

    if (!guestName || !guestEmail || !guestPhone || !reservationDate || !reservationTime) {
      res.status(400).json({ error: 'All reservation contact, date, and time fields are required.' });
      return;
    }

    const reservation = {
      id: nextId('reservations'),
      userId: req.session?.role === 'customer' ? req.session.userId || null : null,
      guestName,
      guestEmail,
      guestPhone,
      reservationDate,
      reservationTime,
      guestsCount,
      seatingPreference,
      specialRequests,
      status: 'confirmed' as const,
      createdAt: new Date().toISOString(),
    };
    db.reservations.unshift(reservation);
    createNotification('admin', 'Table reservation confirmed', `${guestName} · ${guestsCount} guests on ${reservationDate} at ${reservationTime}.`);
    saveDb();
    res.status(201).json({ reservation });
  });

  app.get('/api/reservations/my', requireAuth, (req: AuthedRequest, res) => {
    const db = getDb();
    const mine = db.reservations.filter(
      (r) => r.userId === req.session!.userId || r.guestEmail.toLowerCase() === req.session!.email.toLowerCase(),
    );
    res.json({ reservations: mine });
  });

  // ---------------- EVENTS & BOOKINGS ----------------
  app.post('/api/event-bookings', (req: AuthedRequest, res) => {
    const db = getDb();
    const eventId = Number(req.body?.eventId);
    const pkg = db.eventPackages.find((e) => e.id === eventId);
    if (!pkg) {
      res.status(404).json({ error: 'Selected event package not found.' });
      return;
    }
    const contactName = asCleanString(req.body?.contactName, 120);
    const contactEmail = asCleanString(req.body?.contactEmail, 160).toLowerCase();
    const contactPhone = asCleanString(req.body?.contactPhone, 30);
    const eventDate = asCleanString(req.body?.eventDate, 20);
    const guestCount = Math.min(pkg.maxGuests, Math.max(pkg.minGuests, Math.floor(Number(req.body?.guestCount) || pkg.minGuests)));
    const notes = asCleanString(req.body?.notes, 500);
    if (!contactName || !contactEmail || !contactPhone || !eventDate) {
      res.status(400).json({ error: 'Please complete contact details and preferred event date.' });
      return;
    }
    const booking = {
      id: nextId('eventBookings'),
      eventId: pkg.id,
      eventTitle: pkg.title,
      userId: req.session?.role === 'customer' ? req.session.userId || null : null,
      contactName,
      contactEmail,
      contactPhone,
      eventDate,
      guestCount,
      estimatedTotal: Math.round(guestCount * pkg.pricePerGuest * 100) / 100,
      notes,
      status: 'enquiry' as const,
      createdAt: new Date().toISOString(),
    };
    db.eventBookings.unshift(booking);
    createNotification('admin', 'New event enquiry', `${pkg.title} · ${guestCount} guests on ${eventDate}.`);
    saveDb();
    res.status(201).json({ booking });
  });

  // ---------------- REVIEWS ----------------
  app.get('/api/reviews', (req, res) => {
    const db = getDb();
    const foodItemId = Number(req.query.foodItemId || 0);
    let reviews = db.reviews.filter((r) => r.status === 'approved');
    if (foodItemId) reviews = reviews.filter((r) => r.foodItemId === foodItemId);
    res.json({ reviews });
  });

  app.post('/api/reviews', (req: AuthedRequest, res) => {
    const db = getDb();
    const authorName = asCleanString(req.body?.authorName, 120);
    const comment = asCleanString(req.body?.comment, 800);
    const foodItemId = req.body?.foodItemId ? Number(req.body.foodItemId) : null;
    const rating = Math.min(5, Math.max(1, Math.round(Number(req.body?.rating) || 5)));
    const restaurantRating = Math.min(5, Math.max(1, Math.round(Number(req.body?.restaurantRating) || rating)));
    const photoUrl = sanitizeImageInput(req.body?.photoUrl);

    if (!authorName || comment.length < 5) {
      res.status(400).json({ error: 'Please share your name and a brief review comment.' });
      return;
    }

    const food = foodItemId ? db.foodItems.find((f) => f.id === foodItemId) : null;
    const review = {
      id: nextId('reviews'),
      userId: req.session?.role === 'customer' ? req.session.userId || null : null,
      foodItemId: food ? food.id : null,
      foodItemName: food ? food.name : 'Overall Dining Experience',
      authorName,
      rating,
      restaurantRating,
      comment,
      photoUrl,
      status: 'pending' as const,
      createdAt: new Date().toISOString().split('T')[0],
    };
    db.reviews.unshift(review);
    createNotification('admin', 'New guest review awaiting moderation', `${authorName} left a ${rating}-star review.`);
    saveDb();
    res.status(201).json({ review, message: 'Thank you! Your review has been submitted for moderation.' });
  });

  // ---------------- CONTACT & NEWSLETTER ----------------
  app.post('/api/contact', (req, res) => {
    const db = getDb();
    const name = asCleanString(req.body?.name, 120);
    const email = asCleanString(req.body?.email, 160).toLowerCase();
    const phone = asCleanString(req.body?.phone, 30);
    const subject = asCleanString(req.body?.subject, 160) || 'General Enquiry';
    const message = asCleanString(req.body?.message, 1200);
    if (!name || !email || !message) {
      res.status(400).json({ error: 'Name, email, and message are required.' });
      return;
    }
    const entry = {
      id: nextId('contactMessages'),
      name,
      email,
      phone,
      subject,
      message,
      createdAt: new Date().toISOString(),
    };
    db.contactMessages.unshift(entry);
    createNotification('admin', `Contact enquiry: ${subject}`, `From ${name} (${email}).`);
    saveDb();
    res.status(201).json({ message: 'Your enquiry has been received. Our concierge will respond shortly.' });
  });

  app.post('/api/newsletter', (req, res) => {
    const db = getDb();
    const email = asCleanString(req.body?.email, 160).toLowerCase();
    if (!email || !email.includes('@')) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }
    if (!db.newsletterEmails.includes(email)) {
      db.newsletterEmails.push(email);
      saveDb();
    }
    res.status(201).json({ message: 'Welcome to the Royal Spice tasting circle.' });
  });

  // ---------------- KITCHEN ORDER MANAGEMENT (KDS) ----------------
  app.get('/api/kitchen/orders', requireKitchenOrAdmin, (_req, res) => {
    const db = getDb();
    res.json({
      orders: db.orders.map(attachPaymentToOrder),
      staff: db.staff.filter((s) => ['Executive Chef', 'Sous Chef', 'Kitchen Staff', 'Delivery Partner'].includes(s.role)),
      notifications: db.notifications.filter((n) => n.audience === 'kitchen' || n.audience === 'admin').slice(0, 15),
    });
  });

  app.patch('/api/kitchen/orders/:id', requireKitchenOrAdmin, (req, res) => {
    const db = getDb();
    const id = Number(req.params.id);
    const order = db.orders.find((o) => o.id === id);
    if (!order) {
      res.status(404).json({ error: 'Order not found.' });
      return;
    }
    const allowedStatuses: OrderStatus[] = [
      'placed',
      'confirmed',
      'preparing',
      'ready',
      'out_for_delivery',
      'delivered',
      'cancelled',
    ];
    if (req.body?.status && allowedStatuses.includes(req.body.status)) {
      order.status = req.body.status;
    }
    if (req.body?.priority && ['normal', 'urgent'].includes(req.body.priority)) {
      order.priority = req.body.priority;
    }
    if (req.body?.assignedStaffId !== undefined) {
      order.assignedStaffId = req.body.assignedStaffId ? Number(req.body.assignedStaffId) : null;
    }
    order.updatedAt = new Date().toISOString();
    saveDb();
    res.json({ order: attachPaymentToOrder(order) });
  });

  // ---------------- ADMIN DASHBOARD & FULL CRUD ----------------
  app.get('/api/admin/overview', requireAdmin, (_req, res) => {
    const db = getDb();
    res.json({
      analytics: buildAnalytics(),
      orders: db.orders.map(attachPaymentToOrder),
      payments: db.payments,
      reservations: db.reservations,
      users: db.users.map(sanitizeUser),
      categories: db.categories,
      foodItems: db.foodItems,
      coupons: db.coupons,
      inventory: db.inventory,
      staff: db.staff.map((s) => ({
        ...s,
        todayAttendance: db.attendance.find(
          (a) => a.staffId === s.id && a.attendanceDate === new Date().toISOString().split('T')[0],
        )?.status,
      })),
      eventPackages: db.eventPackages,
      eventBookings: db.eventBookings,
      reviews: db.reviews,
      notifications: db.notifications,
      contactMessages: db.contactMessages,
      newsletterCount: db.newsletterEmails.length,
      settings: db.settings,
    });
  });

  // Menu CRUD
  app.post('/api/admin/menu', requireAdmin, (req, res) => {
    const db = getDb();
    const name = asCleanString(req.body?.name, 140);
    const categoryId = Number(req.body?.categoryId);
    const category = db.categories.find((c) => c.id === categoryId);
    const price = asPositiveNumber(req.body?.price, 0);
    if (!name || !category || price <= 0) {
      res.status(400).json({ error: 'Dish name, category, and positive price are required.' });
      return;
    }
    const slug = `${name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')}-${Date.now().toString().slice(-4)}`;
    const item: FoodItem = {
      id: nextId('foodItems'),
      categoryId: category.id,
      categorySlug: category.slug,
      name,
      slug,
      description: asCleanString(req.body?.description, 600) || 'Signature Royal Spice dish prepared fresh to order.',
      price,
      isVeg: Boolean(req.body?.isVeg),
      spiceLevel: ['Mild', 'Medium', 'Royal Hot'].includes(req.body?.spiceLevel) ? req.body.spiceLevel : 'Medium',
      prepMinutes: Math.max(5, Math.min(90, Math.round(Number(req.body?.prepMinutes) || 20))),
      imageUrl: sanitizeImageInput(req.body?.imageUrl) || '/src/assets/images/dish_butter_chicken_1798010188508.jpg',
      rating: 4.8,
      reviewCount: 0,
      isFeatured: Boolean(req.body?.isFeatured),
      isChefSpecial: Boolean(req.body?.isChefSpecial),
      isTrending: Boolean(req.body?.isTrending),
      isAvailable: req.body?.isAvailable !== false,
      pairWithIds: [],
    };
    db.foodItems.unshift(item);
    saveDb();
    res.status(201).json({ item });
  });

  app.put('/api/admin/menu/:id', requireAdmin, (req, res) => {
    const db = getDb();
    const id = Number(req.params.id);
    const item = db.foodItems.find((f) => f.id === id);
    if (!item) {
      res.status(404).json({ error: 'Dish not found.' });
      return;
    }
    if (req.body?.name) item.name = asCleanString(req.body.name, 140);
    if (req.body?.description !== undefined) item.description = asCleanString(req.body.description, 600);
    if (req.body?.price !== undefined) item.price = Math.max(0.5, asPositiveNumber(req.body.price, item.price));
    if (req.body?.categoryId) {
      const cat = db.categories.find((c) => c.id === Number(req.body.categoryId));
      if (cat) {
        item.categoryId = cat.id;
        item.categorySlug = cat.slug;
      }
    }
    if (typeof req.body?.isVeg === 'boolean') item.isVeg = req.body.isVeg;
    if (typeof req.body?.isAvailable === 'boolean') item.isAvailable = req.body.isAvailable;
    if (typeof req.body?.isFeatured === 'boolean') item.isFeatured = req.body.isFeatured;
    if (typeof req.body?.isChefSpecial === 'boolean') item.isChefSpecial = req.body.isChefSpecial;
    if (typeof req.body?.isTrending === 'boolean') item.isTrending = req.body.isTrending;
    if (['Mild', 'Medium', 'Royal Hot'].includes(req.body?.spiceLevel)) item.spiceLevel = req.body.spiceLevel;
    const img = sanitizeImageInput(req.body?.imageUrl);
    if (img) item.imageUrl = img;
    saveDb();
    res.json({ item });
  });

  app.delete('/api/admin/menu/:id', requireAdmin, (req, res) => {
    const db = getDb();
    const id = Number(req.params.id);
    db.foodItems = db.foodItems.filter((f) => f.id !== id);
    saveDb();
    res.json({ ok: true });
  });

  // Categories CRUD
  app.post('/api/admin/categories', requireAdmin, (req, res) => {
    const db = getDb();
    const name = asCleanString(req.body?.name, 80);
    if (!name) {
      res.status(400).json({ error: 'Category name is required.' });
      return;
    }
    const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    const cat = {
      id: nextId('categories'),
      slug,
      name,
      description: asCleanString(req.body?.description, 200),
      sortOrder: db.categories.length + 1,
      isActive: true,
    };
    db.categories.push(cat);
    saveDb();
    res.status(201).json({ category: cat });
  });

  app.delete('/api/admin/categories/:id', requireAdmin, (req, res) => {
    const db = getDb();
    const id = Number(req.params.id);
    if (db.foodItems.some((f) => f.categoryId === id)) {
      res.status(400).json({ error: 'Move or delete dishes in this category first.' });
      return;
    }
    db.categories = db.categories.filter((c) => c.id !== id);
    saveDb();
    res.json({ ok: true });
  });

  // Coupons CRUD
  app.post('/api/admin/coupons', requireAdmin, (req, res) => {
    const db = getDb();
    const code = asCleanString(req.body?.code, 40).toUpperCase();
    const title = asCleanString(req.body?.title, 120);
    if (!code || !title) {
      res.status(400).json({ error: 'Coupon code and title are required.' });
      return;
    }
    if (db.coupons.some((c) => c.code === code)) {
      res.status(409).json({ error: 'Coupon code already exists.' });
      return;
    }
    const coupon = {
      id: nextId('coupons'),
      code,
      title,
      description: asCleanString(req.body?.description, 220) || 'Limited-time Royal Spice offer.',
      offerType: ['discount', 'festival', 'combo', 'happy_hour'].includes(req.body?.offerType)
        ? req.body.offerType
        : 'discount',
      discountType: req.body?.discountType === 'fixed' ? ('fixed' as const) : ('percent' as const),
      discountValue: Math.max(1, asPositiveNumber(req.body?.discountValue, 10)),
      minOrderAmount: asPositiveNumber(req.body?.minOrderAmount, 0),
      maxDiscount: req.body?.maxDiscount ? asPositiveNumber(req.body.maxDiscount, 0) : null,
      expiresAt: asCleanString(req.body?.expiresAt, 20) || new Date(Date.now() + 30 * 86400_000).toISOString().split('T')[0],
      isActive: true,
    };
    db.coupons.unshift(coupon);
    saveDb();
    res.status(201).json({ coupon });
  });

  app.patch('/api/admin/coupons/:id', requireAdmin, (req, res) => {
    const db = getDb();
    const coupon = db.coupons.find((c) => c.id === Number(req.params.id));
    if (!coupon) {
      res.status(404).json({ error: 'Coupon not found.' });
      return;
    }
    if (typeof req.body?.isActive === 'boolean') coupon.isActive = req.body.isActive;
    saveDb();
    res.json({ coupon });
  });

  app.delete('/api/admin/coupons/:id', requireAdmin, (req, res) => {
    const db = getDb();
    db.coupons = db.coupons.filter((c) => c.id !== Number(req.params.id));
    saveDb();
    res.json({ ok: true });
  });

  // Inventory & Waste Management CRUD
  app.post('/api/admin/inventory', requireAdmin, (req, res) => {
    const db = getDb();
    const name = asCleanString(req.body?.name, 120);
    if (!name) {
      res.status(400).json({ error: 'Ingredient name is required.' });
      return;
    }
    const item = {
      id: nextId('inventory'),
      name,
      category: asCleanString(req.body?.category, 60) || 'Pantry',
      unit: asCleanString(req.body?.unit, 20) || 'kg',
      unitCost: asPositiveNumber(req.body?.unitCost, 1),
      stockQty: asPositiveNumber(req.body?.stockQty, 0),
      reorderLevel: asPositiveNumber(req.body?.reorderLevel, 10),
      expiryDate: asCleanString(req.body?.expiryDate, 20) || new Date(Date.now() + 14 * 86400_000).toISOString().split('T')[0],
      wasteQty: asPositiveNumber(req.body?.wasteQty, 0),
      wasteReason: asCleanString(req.body?.wasteReason, 160) || 'None recorded',
      updatedAt: new Date().toISOString().split('T')[0],
    };
    db.inventory.unshift(item);
    if (item.stockQty <= item.reorderLevel) {
      createNotification('admin', `Low stock: ${item.name}`, `Only ${item.stockQty} ${item.unit} available.`);
    }
    saveDb();
    res.status(201).json({ item });
  });

  app.patch('/api/admin/inventory/:id', requireAdmin, (req, res) => {
    const db = getDb();
    const item = db.inventory.find((i) => i.id === Number(req.params.id));
    if (!item) {
      res.status(404).json({ error: 'Ingredient not found.' });
      return;
    }
    if (req.body?.stockQty !== undefined) item.stockQty = asPositiveNumber(req.body.stockQty, item.stockQty);
    if (req.body?.wasteQty !== undefined) item.wasteQty = asPositiveNumber(req.body.wasteQty, item.wasteQty);
    if (req.body?.wasteReason !== undefined) item.wasteReason = asCleanString(req.body.wasteReason, 160);
    if (req.body?.expiryDate) item.expiryDate = asCleanString(req.body.expiryDate, 20);
    item.updatedAt = new Date().toISOString().split('T')[0];
    if (item.stockQty <= item.reorderLevel) {
      createNotification('admin', `Low stock alert: ${item.name}`, `Stock updated to ${item.stockQty} ${item.unit}.`);
    }
    saveDb();
    res.json({ item });
  });

  // Staff & Attendance CRUD
  app.post('/api/admin/staff', requireAdmin, (req, res) => {
    const db = getDb();
    const fullName = asCleanString(req.body?.fullName, 120);
    const allowedRoles: StaffRole[] = [
      'Executive Chef',
      'Sous Chef',
      'Kitchen Staff',
      'Delivery Partner',
      'Server',
      'Manager',
    ];
    const role: StaffRole = allowedRoles.includes(req.body?.role) ? req.body.role : 'Kitchen Staff';
    if (!fullName) {
      res.status(400).json({ error: 'Employee name is required.' });
      return;
    }
    const member = {
      id: nextId('staff'),
      fullName,
      role,
      phone: asCleanString(req.body?.phone, 30) || '+1 555-0000',
      email: asCleanString(req.body?.email, 160) || `${fullName.toLowerCase().replace(/\s+/g, '.')}@royalspice.example`,
      shiftSchedule: asCleanString(req.body?.shiftSchedule, 100) || 'Tue–Sun · 12:00–21:00',
      status: 'active' as const,
      hiredDate: new Date().toISOString().split('T')[0],
    };
    db.staff.unshift(member);
    saveDb();
    res.status(201).json({ member });
  });

  app.post('/api/admin/attendance', requireAdmin, (req, res) => {
    const db = getDb();
    const staffId = Number(req.body?.staffId);
    const status = ['present', 'absent', 'late', 'leave'].includes(req.body?.status) ? req.body.status : 'present';
    const date = asCleanString(req.body?.attendanceDate, 20) || new Date().toISOString().split('T')[0];
    if (!db.staff.some((s) => s.id === staffId)) {
      res.status(404).json({ error: 'Staff member not found.' });
      return;
    }
    const existing = db.attendance.find((a) => a.staffId === staffId && a.attendanceDate === date);
    if (existing) {
      existing.status = status;
    } else {
      db.attendance.push({ id: nextId('attendance'), staffId, attendanceDate: date, status });
    }
    saveDb();
    res.json({ ok: true });
  });

  app.delete('/api/admin/staff/:id', requireAdmin, (req, res) => {
    const db = getDb();
    db.staff = db.staff.filter((s) => s.id !== Number(req.params.id));
    saveDb();
    res.json({ ok: true });
  });

  // Reservations / Events / Reviews / Notifications Moderation
  app.patch('/api/admin/reservations/:id', requireAdmin, (req, res) => {
    const db = getDb();
    const r = db.reservations.find((x) => x.id === Number(req.params.id));
    if (!r) {
      res.status(404).json({ error: 'Reservation not found.' });
      return;
    }
    if (['pending', 'confirmed', 'seated', 'cancelled'].includes(req.body?.status)) {
      r.status = req.body.status;
    }
    saveDb();
    res.json({ reservation: r });
  });

  app.patch('/api/admin/event-bookings/:id', requireAdmin, (req, res) => {
    const db = getDb();
    const b = db.eventBookings.find((x) => x.id === Number(req.params.id));
    if (!b) {
      res.status(404).json({ error: 'Event booking not found.' });
      return;
    }
    if (['enquiry', 'confirmed', 'completed', 'cancelled'].includes(req.body?.status)) {
      b.status = req.body.status;
    }
    saveDb();
    res.json({ booking: b });
  });

  app.patch('/api/admin/reviews/:id', requireAdmin, (req, res) => {
    const db = getDb();
    const r = db.reviews.find((x) => x.id === Number(req.params.id));
    if (!r) {
      res.status(404).json({ error: 'Review not found.' });
      return;
    }
    if (['pending', 'approved', 'hidden'].includes(req.body?.status)) {
      r.status = req.body.status;
    }
    saveDb();
    res.json({ review: r });
  });

  app.post('/api/admin/loyalty/adjust', requireAdmin, (req, res) => {
    const db = getDb();
    const userId = Number(req.body?.userId);
    const pointsChange = Math.round(Number(req.body?.pointsChange) || 0);
    const reason = asCleanString(req.body?.reason, 160) || 'Admin loyalty adjustment';
    const user = db.users.find((u) => u.id === userId);
    if (!user) {
      res.status(404).json({ error: 'Customer not found.' });
      return;
    }
    user.loyaltyBalance = Math.max(0, user.loyaltyBalance + pointsChange);
    user.membershipTier = computeTier(user.loyaltyBalance);
    db.loyaltyEntries.unshift({
      id: nextId('loyaltyEntries'),
      userId,
      orderId: null,
      pointsChange,
      reason,
      createdAt: new Date().toISOString(),
    });
    saveDb();
    res.json({ user: sanitizeUser(user) });
  });

  app.post('/api/admin/notifications/read-all', requireAdmin, (_req, res) => {
    const db = getDb();
    for (const n of db.notifications) n.isRead = true;
    saveDb();
    res.json({ ok: true });
  });

  app.put('/api/admin/settings', requireAdmin, (req, res) => {
    const db = getDb();
    const s = db.settings;
    if (req.body?.name) s.name = asCleanString(req.body.name, 80);
    if (req.body?.tagline) s.tagline = asCleanString(req.body.tagline, 140);
    if (req.body?.phone) s.phone = asCleanString(req.body.phone, 40);
    if (req.body?.email) s.email = asCleanString(req.body.email, 140);
    if (req.body?.address) s.address = asCleanString(req.body.address, 220);
    if (req.body?.hours) s.hours = asCleanString(req.body.hours, 180);
    if (req.body?.heroTitle) s.heroTitle = asCleanString(req.body.heroTitle, 140);
    if (req.body?.heroSubtitle) s.heroSubtitle = asCleanString(req.body.heroSubtitle, 280);
    if (req.body?.announcement !== undefined) s.announcement = asCleanString(req.body.announcement, 200);
    if (req.body?.taxPercent !== undefined) s.taxPercent = Math.min(25, asPositiveNumber(req.body.taxPercent, s.taxPercent));
    if (req.body?.deliveryFee !== undefined) s.deliveryFee = asPositiveNumber(req.body.deliveryFee, s.deliveryFee);
    if (req.body?.freeDeliveryAbove !== undefined) {
      s.freeDeliveryAbove = asPositiveNumber(req.body.freeDeliveryAbove, s.freeDeliveryAbove);
    }
    saveDb();
    res.json({ settings: s });
  });

  // Downloadable CSV Sales & Waste Reports
  app.get('/api/admin/reports/:type.csv', requireAdmin, (req, res) => {
    const db = getDb();
    const type = req.params.type;
    let csv = '';
    if (type === 'sales') {
      csv = 'Order Number,Date,Customer,Type,Status,Subtotal,Discount,Tax,Total\n';
      csv += db.orders
        .map((o) =>
          [o.orderNumber, o.createdAt, o.customerName, o.orderType, o.status, o.subtotal, o.discountAmount, o.taxAmount, o.totalAmount]
            .map(escapeCsvCell)
            .join(','),
        )
        .join('\n');
    } else if (type === 'waste') {
      csv = 'Ingredient,Category,Stock Qty,Unit,Reorder Level,Waste Qty,Waste Value,Expiry Date,Reason\n';
      csv += db.inventory
        .map((i) =>
          [i.name, i.category, i.stockQty, i.unit, i.reorderLevel, i.wasteQty, (i.wasteQty * i.unitCost).toFixed(2), i.expiryDate, i.wasteReason]
            .map(escapeCsvCell)
            .join(','),
        )
        .join('\n');
    } else {
      res.status(404).json({ error: 'Unknown report type.' });
      return;
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="royal-spice-${type}-report.csv"`);
    res.send(csv);
  });

  // ---------------- VITE MIDDLEWARE OR STATIC SERVING ----------------
  if (!isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (req, res) => {
      if (req.path.startsWith('/api/')) {
        res.status(404).json({ error: 'API route not found.' });
        return;
      }
      const indexHtml = path.join(distDir, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Build output missing.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Royal Spice server running at http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start Royal Spice server:', err);
  process.exit(1);
});
