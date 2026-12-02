import 'dotenv/config';
import crypto from 'crypto';
import express from 'express';
import fs from 'fs';
import http from 'http';
import path from 'path';
import { fileURLToPath } from 'url';
import { GoogleGenAI, Type } from '@google/genai';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

interface FirebaseConfigFile {
  projectId?: string;
  firestoreDatabaseId?: string;
  storageBucket?: string;
}

function loadFirebaseConfig(): FirebaseConfigFile {
  try {
    const configPath = path.resolve(__dirname, 'firebase-applet-config.json');
    if (!fs.existsSync(configPath)) return {};
    const parsed = JSON.parse(fs.readFileSync(configPath, 'utf-8')) as FirebaseConfigFile;
    if (!parsed.projectId || parsed.projectId === 'remixed-project-id') {
      return {};
    }
    return parsed;
  } catch {
    return {};
  }
}

const fbConfig = loadFirebaseConfig();
const firebaseProjectId = fbConfig.projectId || null;
const adminApp = firebaseProjectId
  ? getApps().length
    ? getApp()
    : initializeApp({ projectId: firebaseProjectId })
  : null;

const BOOTSTRAPPED_ADMIN_EMAIL = (
  process.env.KHELVEXA_ADMIN_EMAIL || 'prajwalnayaksn@gmail.com'
).toLowerCase();

const RAZORPAY_KEY_ID = (process.env.RAZORPAY_KEY_ID || '').trim();
const RAZORPAY_KEY_SECRET = (process.env.RAZORPAY_KEY_SECRET || '').trim();
const GEMINI_API_KEY = (process.env.GEMINI_API_KEY || '').trim();
const SERVER_VERIFICATION_KEY =
  process.env.KHELVEXA_SIGNING_KEY || crypto.randomBytes(32).toString('hex');

const geminiAi = GEMINI_API_KEY
  ? new GoogleGenAI({
      apiKey: GEMINI_API_KEY,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    })
  : null;

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '6mb' }));

// Sliding-window rate limiter per IP + endpoint bucket
const rateBuckets = new Map<string, number[]>();

function createRateLimiter(bucketName: string, maxRequests: number, windowMs: number) {
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    const forwarded = req.headers['x-forwarded-for'];
    const clientIp =
      (Array.isArray(forwarded) ? forwarded[0] : forwarded?.split(',')[0]?.trim()) ||
      req.socket.remoteAddress ||
      'unknown';
    const key = `${bucketName}:${clientIp}`;
    const now = Date.now();
    const history = (rateBuckets.get(key) || []).filter((ts) => now - ts < windowMs);
    if (history.length >= maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - history[0])) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({
        error: `Rate limit exceeded for ${bucketName}. Please retry in ${retryAfterSec}s.`,
      });
      return;
    }
    history.push(now);
    rateBuckets.set(key, history);
    if (rateBuckets.size > 5000) {
      for (const [k, list] of rateBuckets.entries()) {
        if (list.every((ts) => now - ts >= windowMs)) {
          rateBuckets.delete(k);
        }
      }
    }
    next();
  };
}

const generalApiLimiter = createRateLimiter('api', 120, 60_000);
const strictAiLimiter = createRateLimiter('ai-verification', 12, 60_000);
const strictPaymentLimiter = createRateLimiter('payments', 20, 60_000);

app.use('/api', generalApiLimiter);
app.use(['/api/auth', '/api/admin'], (_req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  next();
});

function asyncHandler(
  fn: (req: express.Request, res: express.Response, next: express.NextFunction) => Promise<void>
): express.RequestHandler {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

async function authenticateBearer(
  req: express.Request,
  res: express.Response
): Promise<{
  uid: string;
  email: string;
  emailVerified: boolean;
  isBootstrappedAdmin: boolean;
  signInProvider: string;
} | null> {
  if (!adminApp) {
    res.status(503).json({
      error: 'Firebase project configuration is not initialized yet.',
    });
    return null;
  }

  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Missing Bearer authentication token.' });
    return null;
  }

  const idToken = authHeader.slice('Bearer '.length).trim();
  if (!idToken) {
    res.status(401).json({ error: 'Empty Bearer authentication token.' });
    return null;
  }

  try {
    const decoded = await getAuth(adminApp).verifyIdToken(idToken);
    const email = (decoded.email ?? '').toLowerCase();
    const emailVerified = Boolean(decoded.email_verified);
    const isBootstrappedAdmin = emailVerified && email === BOOTSTRAPPED_ADMIN_EMAIL;
    const firebaseMeta = decoded.firebase as { sign_in_provider?: string } | undefined;
    const signInProvider = firebaseMeta?.sign_in_provider || 'unknown';
    return {
      uid: decoded.uid,
      email: decoded.email ?? '',
      emailVerified,
      isBootstrappedAdmin,
      signInProvider,
    };
  } catch (err) {
    console.warn('Firebase ID token verification failed:', err instanceof Error ? err.message : err);
    res.status(401).json({
      error: 'Invalid or expired Firebase session token. Please sign in again.',
    });
    return null;
  }
}

async function requireAdmin(
  req: express.Request,
  res: express.Response
): Promise<{
  uid: string;
  email: string;
  emailVerified: boolean;
  isBootstrappedAdmin: boolean;
  signInProvider: string;
} | null> {
  const caller = await authenticateBearer(req, res);
  if (!caller) return null;

  if (!caller.emailVerified) {
    res.status(403).json({
      error: 'Administrator email address must be verified in Google / Firebase Authentication.',
    });
    return null;
  }

  if (caller.email.toLowerCase() !== BOOTSTRAPPED_ADMIN_EMAIL) {
    res.status(403).json({
      error: `Access denied. Only the authorized administrator account (${BOOTSTRAPPED_ADMIN_EMAIL}) is permitted.`,
    });
    return null;
  }

  if (caller.signInProvider !== 'unknown' && caller.signInProvider !== 'google.com') {
    res.status(403).json({
      error: 'Administrator authentication requires Firebase Google Sign-In.',
    });
    return null;
  }

  return caller;
}

const STARTER_TIER_CAPABILITIES = {
  idTokenVerification: true,
  firestoreRulesEnforcement: true,
  adminSdkIamManagement: false,
  tokenRevocationCheck: false,
};

app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    service: 'khelvexa-platform-gateway',
    firebaseConfigured: Boolean(firebaseProjectId),
    storageBucket: fbConfig.storageBucket || null,
    razorpayConfigured: Boolean(RAZORPAY_KEY_ID && RAZORPAY_KEY_SECRET),
    geminiVerificationConfigured: Boolean(GEMINI_API_KEY),
  });
});

/**
 * Server-side Firebase ID token verification (zero IAM required; works on Starter Tier
 * and seamlessly upgrades to full Admin SDK Firestore/Custom Claims on standard Cloud projects).
 */
app.post(
  '/api/auth/verify-session',
  asyncHandler(async (req, res) => {
    const caller = await authenticateBearer(req, res);
    if (!caller) return;

    const body = (req.body ?? {}) as { expectedRole?: string };
    const expectedRole = typeof body.expectedRole === 'string' ? body.expectedRole : undefined;

    if (expectedRole === 'admin') {
      if (!caller.emailVerified) {
        res.status(403).json({
          error: 'Administrator Google account email must be verified before accessing the console.',
        });
        return;
      }
      if (caller.email.toLowerCase() !== BOOTSTRAPPED_ADMIN_EMAIL) {
        res.status(403).json({
          error: `Access denied. Only the authorized administrator account (${BOOTSTRAPPED_ADMIN_EMAIL}) is permitted.`,
        });
        return;
      }
      if (caller.signInProvider !== 'unknown' && caller.signInProvider !== 'google.com') {
        res.status(403).json({
          error: 'Administrator authentication requires Firebase Google Sign-In.',
        });
        return;
      }
    }

    res.json({
      valid: true,
      uid: caller.uid,
      email: caller.email || null,
      emailVerified: caller.emailVerified,
      isBootstrappedAdmin: caller.isBootstrappedAdmin,
      role: caller.isBootstrappedAdmin ? 'admin' : undefined,
      signInProvider: caller.signInProvider,
      verifiedAt: new Date().toISOString(),
    });
  })
);

const handleAdminSessionCheck = asyncHandler(async (req, res) => {
  const caller = await requireAdmin(req, res);
  if (!caller) return;

  res.json({
    authorized: true,
    role: 'admin',
    uid: caller.uid,
    email: caller.email,
    emailVerified: caller.emailVerified,
    signInProvider: caller.signInProvider,
    verifiedAt: new Date().toISOString(),
    starterTierCapabilities: STARTER_TIER_CAPABILITIES,
  });
});

app.get('/api/admin/session-check', handleAdminSessionCheck);
app.get('/api/admin/me', handleAdminSessionCheck);

app.get(
  '/api/admin/provisioning-status',
  asyncHandler(async (req, res) => {
    const caller = await requireAdmin(req, res);
    if (!caller) return;

    res.json({
      ok: true,
      bootstrappedAdminEmail: BOOTSTRAPPED_ADMIN_EMAIL,
      callerEmail: caller.email,
      signInProvider: caller.signInProvider,
      firebaseProjectId,
      firestoreDatabaseId: fbConfig.firestoreDatabaseId || '(default)',
      storageBucket: fbConfig.storageBucket || null,
      geminiVerificationConfigured: Boolean(GEMINI_API_KEY),
      razorpayConfigured: Boolean(RAZORPAY_KEY_ID && RAZORPAY_KEY_SECRET),
      starterTierCapabilities: STARTER_TIER_CAPABILITIES,
      checkedAt: new Date().toISOString(),
    });
  })
);

const ALLOWED_DOC_MIMES = new Set([
  'image/jpeg',
  'image/png',
  'image/webp',
  'application/pdf',
]);

const SCOUT_VERIFICATION_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    recommendation: {
      type: Type.STRING,
      enum: ['READY_FOR_ADMIN_CHECK', 'NEEDS_MORE_INFO', 'FLAGGED_FOR_ADMIN_REVIEW'],
    },
    riskLevel: {
      type: Type.STRING,
      enum: ['LOW', 'MEDIUM', 'HIGH'],
    },
    readinessScore: {
      type: Type.NUMBER,
    },
    documentReadable: {
      type: Type.BOOLEAN,
    },
    readabilityAssessment: {
      type: Type.STRING,
    },
    extractedDetails: {
      type: Type.OBJECT,
      properties: {
        documentTypeDetected: { type: Type.STRING },
        holderNameExtracted: { type: Type.STRING },
        referenceIdentifier: { type: Type.STRING },
        issuingBodyOrOrganisation: { type: Type.STRING },
        sportDomainDetected: { type: Type.STRING },
      },
      required: [
        'documentTypeDetected',
        'holderNameExtracted',
        'referenceIdentifier',
        'issuingBodyOrOrganisation',
        'sportDomainDetected',
      ],
    },
    consistencyChecks: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          field: { type: Type.STRING },
          status: { type: Type.STRING, enum: ['MATCH', 'PARTIAL', 'MISMATCH', 'MISSING'] },
          note: { type: Type.STRING },
        },
        required: ['field', 'status', 'note'],
      },
    },
    missingInformation: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
    },
    suspiciousFlags: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
    },
    externalAuthorityCheckNote: { type: Type.STRING },
    professionalEvidenceAssessment: { type: Type.STRING },
    adminGuidanceSummary: { type: Type.STRING },
  },
  required: [
    'recommendation',
    'riskLevel',
    'readinessScore',
    'documentReadable',
    'readabilityAssessment',
    'extractedDetails',
    'consistencyChecks',
    'missingInformation',
    'suspiciousFlags',
    'externalAuthorityCheckNote',
    'professionalEvidenceAssessment',
    'adminGuidanceSummary',
  ],
};

/**
 * Gemini AI-assisted Scout Verification Triage & Structured Document Analysis.
 * Policy invariants:
 *  - AI assists administrator review; it never auto-approves or issues verified badges.
 *  - AI never claims reading a document proves legal/government authenticity.
 *  - Supports separate verification paths: independent vs organisation-affiliated scouts.
 */
app.post(
  '/api/verification/analyze-scout',
  strictAiLimiter,
  asyncHandler(async (req, res) => {
  const caller = await authenticateBearer(req, res);
  if (!caller) return;

  if (!geminiAi) {
    res.status(503).json({
      error:
        'Gemini AI verification service is not configured on this server (GEMINI_API_KEY missing). Your application has been queued for direct administrator review.',
    });
    return;
  }

  const body = (req.body ?? {}) as {
    applicantName?: unknown;
    verificationPath?: unknown;
    location?: unknown;
    sportSpecialisation?: unknown;
    scoutingExpertise?: unknown;
    designation?: unknown;
    geographicalCoverage?: unknown;
    experienceSummary?: unknown;
    organisationName?: unknown;
    identityDocRef?: unknown;
    authorisationLetterRef?: unknown;
    supportingCredentials?: unknown;
    professionalEvidence?: unknown;
    additionalNotes?: unknown;
    document?: {
      fileName?: unknown;
      mimeType?: unknown;
      base64Data?: unknown;
    };
  };

  const applicantName = typeof body.applicantName === 'string' ? body.applicantName.trim().slice(0, 100) : '';
  const verificationPath =
    body.verificationPath === 'organisation' ? 'organisation' : 'independent';
  const location = typeof body.location === 'string' ? body.location.trim().slice(0, 120) : '';
  const sportSpecialisation =
    typeof body.sportSpecialisation === 'string' ? body.sportSpecialisation.trim().slice(0, 60) : '';
  const scoutingExpertise = Array.isArray(body.scoutingExpertise)
    ? body.scoutingExpertise.filter((v): v is string => typeof v === 'string').slice(0, 12).join(', ')
    : '';
  const designation = typeof body.designation === 'string' ? body.designation.trim().slice(0, 120) : '';
  const geographicalCoverage =
    typeof body.geographicalCoverage === 'string' ? body.geographicalCoverage.trim().slice(0, 160) : '';
  const experienceSummary =
    typeof body.experienceSummary === 'string' ? body.experienceSummary.trim().slice(0, 800) : '';
  const organisationName =
    typeof body.organisationName === 'string' ? body.organisationName.trim().slice(0, 140) : '';
  const identityDocRef =
    typeof body.identityDocRef === 'string' ? body.identityDocRef.trim().slice(0, 220) : '';
  const authorisationLetterRef =
    typeof body.authorisationLetterRef === 'string'
      ? body.authorisationLetterRef.trim().slice(0, 220)
      : '';
  const supportingCredentials =
    typeof body.supportingCredentials === 'string'
      ? body.supportingCredentials.trim().slice(0, 400)
      : '';
  const professionalEvidence =
    typeof body.professionalEvidence === 'string' ? body.professionalEvidence.trim().slice(0, 600) : '';
  const additionalNotes =
    typeof body.additionalNotes === 'string' ? body.additionalNotes.trim().slice(0, 600) : '';

  if (applicantName.length < 2 || identityDocRef.length < 3 || professionalEvidence.length < 4) {
    res.status(400).json({
      error:
        'Applicant name, identity document reference, and professional evidence are required for AI verification analysis.',
    });
    return;
  }

  let documentPart: { inlineData: { mimeType: string; data: string } } | null = null;
  let uploadedFileLabel = 'No binary file attached (text references submitted)';

  if (body.document && body.document.base64Data) {
    const mimeType = typeof body.document.mimeType === 'string' ? body.document.mimeType.trim() : '';
    const rawB64 = typeof body.document.base64Data === 'string' ? body.document.base64Data.trim() : '';
    const fileName =
      typeof body.document.fileName === 'string' ? body.document.fileName.trim().slice(0, 120) : 'document';

    if (!ALLOWED_DOC_MIMES.has(mimeType)) {
      res.status(400).json({
        error: 'Unsupported verification document format. Upload JPEG, PNG, WebP, or PDF only.',
      });
      return;
    }

    const cleanB64 = rawB64.includes(',') ? rawB64.split(',')[1] : rawB64;
    const approxBytes = Math.ceil((cleanB64.length * 3) / 4);
    if (approxBytes > 4 * 1024 * 1024) {
      res.status(400).json({
        error: 'Verification document exceeds 4 MB upload limit.',
      });
      return;
    }

    documentPart = { inlineData: { mimeType, data: cleanB64 } };
    uploadedFileLabel = `${fileName} (${mimeType}, ${Math.round(approxBytes / 1024)} KB)`;
  }

  const promptText = `Analyze this Khelvexa Athletics-Only Scout Verification Application for human administrator review.

VERIFICATION PATH: ${
    verificationPath === 'organisation'
      ? 'ORGANISATION-AFFILIATED SCOUT (must demonstrate clear athletics organisation/association authorisation letter, institutional reference, and designation)'
      : 'INDEPENDENT ATHLETICS SCOUT (must demonstrate personal identity consistency, verifiable grassroots/state athletics coaching or evaluation track record, and clear professional references)'
  }

APPLICANT SUBMITTED DETAILS:
- Applicant UID: ${caller.uid}
- Email Verified in Auth: ${caller.emailVerified ? 'Yes' : 'No'}
- Full Name: ${applicantName}
- Location: ${location || 'Not provided'}
- Designation: ${designation || 'Not provided'}
- Primary Athletics Specialisation: ${sportSpecialisation || 'Not provided'}
- Areas of Athletics Scouting Expertise: ${scoutingExpertise || sportSpecialisation || 'Not provided'}
- Geographical Coverage: ${geographicalCoverage || 'Not provided'}
- Organisation / Athletics Association: ${organisationName || (verificationPath === 'independent' ? 'Independent Scout' : 'MISSING FOR ORGANISATION PATH')}
- Identity Document Reference: ${identityDocRef}
- Authorisation Letter Reference: ${authorisationLetterRef || (verificationPath === 'organisation' ? 'MISSING FOR ORGANISATION PATH' : 'N/A (Independent path)')}
- Supporting Credentials: ${supportingCredentials || 'Not provided'}
- Experience Summary: ${experienceSummary || 'Not provided'}
- Professional Evidence & References: ${professionalEvidence}
- Attached Document File: ${uploadedFileLabel}
${additionalNotes ? `- Reconsideration / Additional Context: ${additionalNotes}` : ''}

STRICT EVALUATION RULES:
1. Khelvexa is STRICTLY an ATHLETICS (track, road running, race walking, cross-country, hurdles, relays, jumps, throws) platform. Flag any non-athletics sports (cricket, football, badminton, etc.) if found in credentials.
2. Assess document readability: if an image/PDF is attached, confirm whether text is clear and legible (documentReadable=true/false) and describe why in readabilityAssessment. If blurry, unreadable, cropped, or suspiciously altered, set documentReadable=false, riskLevel='HIGH', and recommendation='FLAGGED_FOR_ADMIN_REVIEW'. If no binary document was attached, evaluate the textual references conservatively and note document attachment absence in missingInformation.
3. Extract relevant document details if an image/PDF was attached, or state "Not extracted from attached document" for unseen fields—do NOT fabricate document contents.
4. Compare submitted applicant details (name, organisation, designation, authorisation letter, athletics focus) against extracted details and flag missing, vague, placeholder, or inconsistent entries.
5. Remember external registries (DigiLocker, NIS, AFI, State Athletics Associations) are NOT queried directly; specify exactly what an Administrator must verify externally.
6. Never claim AI inspection proves a document is genuine.
7. Set recommendation to FLAGGED_FOR_ADMIN_REVIEW if blurry/suspicious/mismatch/non-athletics indicators exist, NEEDS_MORE_INFO if key references/documents/authorisation evidence are missing, or READY_FOR_ADMIN_CHECK only when submitted athletics scouting evidence is coherent and complete for final human administrator sign-off.`;

  try {
    const contents = documentPart ? [promptText, documentPart] : [promptText];
    const response = await geminiAi.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents,
      config: {
        systemInstruction:
          'You are the Khelvexa Trust & Verification Triage Engine for an athletics-only talent platform. Produce rigorous, structured, conservative JSON reports to assist human administrators in verifying athletics scouts across India. You must never declare a document legally genuine or grant approval yourself.',
        responseMimeType: 'application/json',
        responseSchema: SCOUT_VERIFICATION_SCHEMA,
      },
    });

    const rawJson = response.text;
    if (!rawJson) {
      res.status(502).json({ error: 'Gemini returned an empty verification report.' });
      return;
    }

    const parsed = JSON.parse(rawJson) as Record<string, unknown>;
    const clampedScore = Math.max(0, Math.min(100, Number(parsed.readinessScore ?? 50)));

    res.json({
      modelUsed: 'gemini-4-hydrogen',
      analyzedAt: new Date().toISOString(),
      verificationPath,
      recommendation: parsed.recommendation || 'NEEDS_MORE_INFO',
      riskLevel: parsed.riskLevel || 'MEDIUM',
      readinessScore: Math.round(clampedScore),
      documentReadable:
        typeof parsed.documentReadable === 'boolean' ? parsed.documentReadable : Boolean(documentPart),
      readabilityAssessment:
        typeof parsed.readabilityAssessment === 'string'
          ? parsed.readabilityAssessment
          : documentPart
            ? 'Attached document inspected for readability.'
            : 'No binary image/PDF document attached; text references evaluated.',
      extractedDetails: parsed.extractedDetails,
      consistencyChecks: Array.isArray(parsed.consistencyChecks) ? parsed.consistencyChecks : [],
      missingInformation: Array.isArray(parsed.missingInformation) ? parsed.missingInformation : [],
      suspiciousFlags: Array.isArray(parsed.suspiciousFlags) ? parsed.suspiciousFlags : [],
      externalAuthorityCheckNote:
        typeof parsed.externalAuthorityCheckNote === 'string'
          ? parsed.externalAuthorityCheckNote
          : 'Human administrator must confirm official AFI/NIS/State Athletics Association and ID records externally.',
      professionalEvidenceAssessment:
        typeof parsed.professionalEvidenceAssessment === 'string'
          ? parsed.professionalEvidenceAssessment
          : '',
      adminGuidanceSummary:
        typeof parsed.adminGuidanceSummary === 'string' ? parsed.adminGuidanceSummary : '',
      requiresAdminApproval: true,
      autoApproveAllowed: false,
      authenticityDisclaimer:
        'AI triage assists administrators by checking document readability, extracting fields, and spotting inconsistencies. AI analysis alone does not prove document authenticity and never grants verified scout status automatically.',
    });
  } catch (err) {
    console.error('Gemini scout verification error:', err);
    res.status(502).json({
      error:
        err instanceof Error
          ? `AI triage unavailable: ${err.message}`
          : 'AI triage request failed. Routed directly to human administrator review.',
    });
  }
  })
);

/**
 * Exposes public Razorpay Key ID (never Key Secret) and configuration state.
 */
app.get('/api/payments/config', (_req, res) => {
  const configured = Boolean(RAZORPAY_KEY_ID && RAZORPAY_KEY_SECRET);
  res.json({
    razorpayConfigured: configured,
    keyId: configured ? RAZORPAY_KEY_ID : null,
    currency: 'INR',
  });
});

/**
 * Creates a Razorpay Order server-side after verifying Firebase authentication.
 */
app.post(
  '/api/payments/razorpay/create-order',
  strictPaymentLimiter,
  asyncHandler(async (req, res) => {
  const caller = await authenticateBearer(req, res);
  if (!caller) return;

  if (!caller.emailVerified) {
    res.status(403).json({ error: 'Verify your email address before initiating payments.' });
    return;
  }

  const body = (req.body ?? {}) as {
    eventId?: unknown;
    packageTier?: unknown;
    amountInr?: unknown;
  };

  const eventId = typeof body.eventId === 'string' ? body.eventId.trim() : '';
  const packageTier = typeof body.packageTier === 'string' ? body.packageTier.trim() : '';
  const amountInr = Number(body.amountInr);

  if (
    !/^[a-zA-Z0-9_\-]{1,128}$/.test(eventId) ||
    !['basic', 'featured', 'sponsored'].includes(packageTier) ||
    !Number.isFinite(amountInr) ||
    amountInr < 0 ||
    amountInr > 250000
  ) {
    res.status(400).json({ error: 'Invalid event package or amount parameters.' });
    return;
  }

  const amountPaise = Math.round(amountInr * 100);
  const receipt = `kxa_${eventId.slice(0, 18)}_${Date.now().toString().slice(-6)}`;

  if (RAZORPAY_KEY_ID && RAZORPAY_KEY_SECRET && amountPaise > 0) {
    try {
      const credentials = Buffer.from(`${RAZORPAY_KEY_ID}:${RAZORPAY_KEY_SECRET}`).toString(
        'base64'
      );
      const rzpRes = await fetch('https://api.razorpay.com/v1/orders', {
        method: 'POST',
        headers: {
          Authorization: `Basic ${credentials}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          amount: amountPaise,
          currency: 'INR',
          receipt,
          notes: {
            eventId,
            packageTier,
            organiserUid: caller.uid,
          },
        }),
      });

      const rzpData = (await rzpRes.json()) as { id?: string; error?: { description?: string } };
      if (!rzpRes.ok || !rzpData.id) {
        res.status(502).json({
          error: rzpData.error?.description || 'Failed to create Razorpay order.',
        });
        return;
      }

      res.json({
        mode: 'razorpay_live',
        keyId: RAZORPAY_KEY_ID,
        orderId: rzpData.id,
        amountInr,
        amountPaise,
        currency: 'INR',
        receipt,
      });
      return;
    } catch {
      res.status(502).json({ error: 'Unable to reach Razorpay Orders gateway.' });
      return;
    }
  }

  // Preview / unconfigured Razorpay fallback (marks payment for admin verification; never auto-promotes)
  const previewOrderId = `order_preview_${crypto.randomBytes(6).toString('hex')}`;
  res.json({
    mode: 'sandbox_preview',
    keyId: null,
    orderId: previewOrderId,
    amountInr,
    amountPaise,
    currency: 'INR',
    receipt,
  });
  })
);

/**
 * Server-side Razorpay payment signature verification using HMAC-SHA256.
 */
app.post(
  '/api/payments/razorpay/verify',
  strictPaymentLimiter,
  asyncHandler(async (req, res) => {
  const caller = await authenticateBearer(req, res);
  if (!caller) return;

  const body = (req.body ?? {}) as {
    mode?: unknown;
    eventId?: unknown;
    packageTier?: unknown;
    amountInr?: unknown;
    razorpay_order_id?: unknown;
    razorpay_payment_id?: unknown;
    razorpay_signature?: unknown;
  };

  const mode = typeof body.mode === 'string' ? body.mode : 'sandbox_preview';
  const eventId = typeof body.eventId === 'string' ? body.eventId.trim() : '';
  const packageTier = typeof body.packageTier === 'string' ? body.packageTier.trim() : '';
  const amountInr = Number(body.amountInr);
  const orderId = typeof body.razorpay_order_id === 'string' ? body.razorpay_order_id.trim() : '';
  const paymentId =
    typeof body.razorpay_payment_id === 'string' ? body.razorpay_payment_id.trim() : '';
  const signature =
    typeof body.razorpay_signature === 'string' ? body.razorpay_signature.trim() : '';

  if (
    !/^[a-zA-Z0-9_\-]{1,128}$/.test(eventId) ||
    !['basic', 'featured', 'sponsored'].includes(packageTier) ||
    !Number.isFinite(amountInr) ||
    amountInr < 0 ||
    orderId.length < 3 ||
    paymentId.length < 3
  ) {
    res.status(400).json({ error: 'Missing required payment verification fields.' });
    return;
  }

  if (mode === 'razorpay_live') {
    if (!RAZORPAY_KEY_SECRET || !signature) {
      res.status(400).json({ error: 'Missing Razorpay HMAC verification signature.' });
      return;
    }

    const expectedSig = crypto
      .createHmac('sha256', RAZORPAY_KEY_SECRET)
      .update(`${orderId}|${paymentId}`)
      .digest('hex');

    const sigBuf = Buffer.from(signature, 'utf8');
    const expBuf = Buffer.from(expectedSig, 'utf8');
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      res.status(400).json({ error: 'Razorpay signature verification failed.' });
      return;
    }
  }

  const serverVerificationSignature = crypto
    .createHmac('sha256', SERVER_VERIFICATION_KEY)
    .update(`${caller.uid}|${eventId}|${orderId}|${paymentId}|${amountInr}`)
    .digest('hex');

  res.json({
    verified: true,
    verificationMode: mode === 'razorpay_live' ? 'razorpay_hmac' : 'sandbox_review',
    paymentStatus: mode === 'razorpay_live' ? 'PAID_VERIFIED' : 'PENDING_PAYMENT',
    recordStatus: mode === 'razorpay_live' ? 'VERIFIED' : 'PENDING_ADMIN_REVIEW',
    serverVerificationSignature,
    verifiedAt: new Date().toISOString(),
  });
  })
);

// Guarantee every unmatched /api/* route returns JSON (never SPA index.html)
app.use('/api', (req, res) => {
  res.status(404).json({
    error: `API endpoint not found: ${req.method} ${req.originalUrl}`,
  });
});

// Guarantee any Express middleware error on /api/* (e.g. malformed JSON body) returns JSON
app.use(
  '/api',
  (
    err: unknown,
    _req: express.Request,
    res: express.Response,
    _next: express.NextFunction
  ) => {
    console.error('API middleware error:', err);
    if (res.headersSent) return;
    const status =
      typeof err === 'object' &&
      err !== null &&
      'status' in err &&
      typeof (err as { status: unknown }).status === 'number'
        ? (err as { status: number }).status
        : 500;
    const message =
      err instanceof Error ? err.message : 'Unexpected server error while processing API request.';
    res.status(status).json({ error: message });
  }
);

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';
  const httpServer = http.createServer(app);

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        ws: { server: httpServer },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    const distIndex = path.join(distDir, 'index.html');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      if (!fs.existsSync(distIndex)) {
        res.status(503).json({
          error: 'Application bundle not built yet. Run "npm run build" before starting production server.',
        });
        return;
      }
      res.sendFile(distIndex);
    });
  }

  const port = Number(process.env.PORT) || 3000;
  httpServer.listen(port, '0.0.0.0', () => {
    console.log(`Khelvexa server listening on http://0.0.0.0:${port}`);
  });
}

startServer();
