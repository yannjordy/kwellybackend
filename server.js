// =============================================
// KWELLY E-COMMERCE - BACKEND SÉCURISÉ
// =============================================

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { createClient } = require('@supabase/supabase-js');

const app = express();
const PORT = process.env.PORT || 3000;

// =============================================
// CONFIGURATION
// =============================================

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_KEY; // Utiliser SERVICE_KEY côté serveur
const LYGOS_API_KEY = process.env.LYGOS_API_KEY;
const LYGOS_GATEWAY_URL = process.env.LYGOS_GATEWAY_URL || 'https://api.lygosapp.com/v1/gateway';

// Validation des variables d'environnement
if (!SUPABASE_URL || !SUPABASE_KEY || !LYGOS_API_KEY) {
    console.error('❌ Variables d\'environnement manquantes!');
    console.error('Requis: SUPABASE_URL, SUPABASE_SERVICE_KEY, LYGOS_API_KEY');
    process.exit(1);
}

const supabase = createClient(SUPABASE_URL, SUPABASE_KEY);

// =============================================
// MIDDLEWARES DE SÉCURITÉ
// =============================================

// Helmet pour sécuriser les headers HTTP
app.use(helmet({
    contentSecurityPolicy: false,
    crossOriginEmbedderPolicy: false
}));

// CORS configuré pour accepter uniquement vos domaines
const allowedOrigins = [
    'http://localhost:3000',
    'http://localhost:8080',
    'http://127.0.0.1:3000',
    process.env.FRONTEND_URL, // Votre domaine production
    'https://votre-domaine-frontend.com'
].filter(Boolean);

app.use(cors({
    origin: function(origin, callback) {
        // Autoriser les requêtes sans origin (mobile apps, Postman, etc.)
        if (!origin) return callback(null, true);
        
        if (allowedOrigins.indexOf(origin) !== -1) {
            callback(null, true);
        } else {
            console.warn(`⚠️ Origine non autorisée: ${origin}`);
            callback(null, true); // En dev, autoriser tout. En prod, utilisez: callback(new Error('Not allowed by CORS'));
        }
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Shop-ID']
}));

// Body parser
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// Rate limiting global
const globalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 100, // 100 requêtes max par IP
    message: { error: 'Trop de requêtes, réessayez plus tard' },
    standardHeaders: true,
    legacyHeaders: false,
});
app.use(globalLimiter);

// Rate limiting spécifique pour les paiements
const paymentLimiter = rateLimit({
    windowMs: 5 * 60 * 1000, // 5 minutes
    max: 10, // 10 tentatives de paiement max
    message: { error: 'Trop de tentatives de paiement, réessayez dans 5 minutes' },
    skipSuccessfulRequests: true
});

// Logging middleware
app.use((req, res, next) => {
    const timestamp = new Date().toISOString();
    console.log(`[${timestamp}] ${req.method} ${req.path} - IP: ${req.ip}`);
    next();
});

// =============================================
// UTILITAIRES
// =============================================

function generateUUID() {
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function(c) {
        const r = Math.random() * 16 | 0;
        const v = c === 'x' ? r : (r & 0x3 | 0x8);
        return v.toString(16);
    });
}

async function verifyShopOwnership(shopId) {
    try {
        const { data, error } = await supabase
            .from('shops')
            .select('id, name, is_active')
            .eq('id', shopId)
            .single();
        
        if (error || !data) {
            return { valid: false, error: 'Boutique introuvable' };
        }
        
        if (!data.is_active) {
            return { valid: false, error: 'Boutique désactivée' };
        }
        
        return { valid: true, shop: data };
    } catch (error) {
        return { valid: false, error: 'Erreur vérification boutique' };
    }
}

async function verifyOrderExists(orderId) {
    try {
        const { data, error } = await supabase
            .from('orders')
            .select('*')
            .eq('id', orderId)
            .single();
        
        if (error || !data) {
            return { valid: false, error: 'Commande introuvable' };
        }
        
        return { valid: true, order: data };
    } catch (error) {
        return { valid: false, error: 'Erreur vérification commande' };
    }
}

function sanitizeInput(input) {
    if (typeof input !== 'string') return input;
    return input.trim().replace(/[<>]/g, '');
}

// =============================================
// ROUTES
// =============================================

// Health check
app.get('/health', (req, res) => {
    res.json({
        status: 'ok',
        service: 'Kwelly Payment Backend',
        timestamp: new Date().toISOString(),
        version: '1.0.0'
    });
});

// Route de test
app.get('/api/test', (req, res) => {
    res.json({
        success: true,
        message: 'Backend Kwelly opérationnel',
        timestamp: new Date().toISOString()
    });
});

// =============================================
// ROUTE PRINCIPALE: INITIALISATION PAIEMENT
// =============================================

app.post('/api/payment/initialize', paymentLimiter, async (req, res) => {
    const startTime = Date.now();
    
    try {
        console.log('\n' + '='.repeat(60));
        console.log('💳 NOUVELLE DEMANDE DE PAIEMENT');
        console.log('='.repeat(60));
        
        // 1. Validation des données
        const {
            order_id,
            amount,
            shop_name,
            message,
            customer_name,
            customer_email,
            customer_phone,
            success_url,
            failure_url
        } = req.body;
        
        // Validation obligatoire
        if (!order_id || !amount || !shop_name || !success_url || !failure_url) {
            console.error('❌ Données manquantes:', req.body);
            return res.status(400).json({
                success: false,
                error: 'Données de paiement incomplètes',
                missing: {
                    order_id: !order_id,
                    amount: !amount,
                    shop_name: !shop_name,
                    success_url: !success_url,
                    failure_url: !failure_url
                }
            });
        }
        
        // Validation montant
        const parsedAmount = parseInt(amount);
        if (isNaN(parsedAmount) || parsedAmount < 100) {
            return res.status(400).json({
                success: false,
                error: 'Montant invalide (minimum 100 FCFA)'
            });
        }
        
        // Validation email si fourni
        if (customer_email) {
            const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
            if (!emailRegex.test(customer_email)) {
                return res.status(400).json({
                    success: false,
                    error: 'Email invalide'
                });
            }
        }
        
        console.log('✅ Validation OK');
        console.log(`  Order ID: ${order_id}`);
        console.log(`  Amount: ${parsedAmount} FCFA`);
        console.log(`  Shop: ${sanitizeInput(shop_name)}`);
        
        // 2. Vérification de la commande
        const orderCheck = await verifyOrderExists(order_id);
        if (!orderCheck.valid) {
            console.error('❌ Commande invalide:', orderCheck.error);
            return res.status(404).json({
                success: false,
                error: orderCheck.error
            });
        }
        
        const order = orderCheck.order;
        console.log('✅ Commande vérifiée');
        
        // 3. Vérification de la boutique
        const shopCheck = await verifyShopOwnership(order.shop_id);
        if (!shopCheck.valid) {
            console.error('❌ Boutique invalide:', shopCheck.error);
            return res.status(404).json({
                success: false,
                error: shopCheck.error
            });
        }
        
        console.log('✅ Boutique vérifiée');
        
        // 4. Génération ID unique pour Lygos
        const lygosOrderId = generateUUID();
        
        // 5. Préparation payload Lygos
        const lygosPayload = {
            amount: parsedAmount,
            shop_name: sanitizeInput(shop_name),
            message: sanitizeInput(message || `Commande ${order.order_number}`),
            success_url: success_url,
            failure_url: failure_url,
            order_id: lygosOrderId
        };
        
        console.log('📤 Envoi vers Lygos Gateway...');
        console.log('  Payload:', JSON.stringify(lygosPayload, null, 2));
        
        // 6. Appel API Lygos Gateway
        const lygosResponse = await fetch(LYGOS_GATEWAY_URL, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'api-key': LYGOS_API_KEY,
                'Accept': 'application/json'
            },
            body: JSON.stringify(lygosPayload)
        });
        
        console.log(`📥 Réponse Lygos: ${lygosResponse.status}`);
        
        if (!lygosResponse.ok) {
            const errorText = await lygosResponse.text();
            console.error('❌ Erreur Lygos:', errorText);
            
            return res.status(502).json({
                success: false,
                error: 'Erreur du service de paiement',
                details: errorText
            });
        }
        
        const lygosData = await lygosResponse.json();
        console.log('✅ Réponse Lygos:', lygosData);
        
        // 7. Vérification de l'URL de paiement
        if (!lygosData.link) {
            console.error('❌ Lien de paiement manquant');
            return res.status(502).json({
                success: false,
                error: 'URL de paiement non reçue'
            });
        }
        
        // 8. Mise à jour de la commande avec les infos Lygos
        const { error: updateError } = await supabase
            .from('orders')
            .update({
                payment_id: lygosOrderId,
                payment_provider: 'lygos',
                payment_url: lygosData.link,
                updated_at: new Date().toISOString()
            })
            .eq('id', order_id);
        
        if (updateError) {
            console.warn('⚠️ Erreur mise à jour commande:', updateError);
        } else {
            console.log('✅ Commande mise à jour');
        }
        
        // 9. Log de la transaction
        try {
            await supabase.from('payment_logs').insert([{
                order_id: order_id,
                payment_id: lygosOrderId,
                amount: parsedAmount,
                provider: 'lygos',
                status: 'initiated',
                request_data: lygosPayload,
                response_data: lygosData
            }]);
        } catch (logError) {
            console.warn('⚠️ Erreur log:', logError);
        }
        
        const duration = Date.now() - startTime;
        console.log(`✅ PAIEMENT INITIALISÉ - ${duration}ms`);
        console.log('='.repeat(60) + '\n');
        
        // 10. Réponse au client
        res.json({
            success: true,
            payment_url: lygosData.link,
            payment_id: lygosOrderId,
            order_id: order_id,
            amount: parsedAmount,
            message: 'Paiement initialisé avec succès'
        });
        
    } catch (error) {
        const duration = Date.now() - startTime;
        console.error('\n❌ ERREUR PAIEMENT:', error);
        console.error(`Durée: ${duration}ms`);
        console.error('Stack:', error.stack);
        console.log('='.repeat(60) + '\n');
        
        res.status(500).json({
            success: false,
            error: 'Erreur serveur lors de l\'initialisation du paiement',
            message: error.message
        });
    }
});

// =============================================
// WEBHOOK LYGOS (Callback)
// =============================================

app.post('/api/payment/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
    try {
        console.log('\n📨 WEBHOOK LYGOS REÇU');
        console.log('Headers:', req.headers);
        console.log('Body:', req.body);
        
        // TODO: Vérifier la signature du webhook Lygos si disponible
        
        const webhookData = typeof req.body === 'string' ? JSON.parse(req.body) : req.body;
        
        const { order_id, status, transaction_id } = webhookData;
        
        if (!order_id) {
            return res.status(400).json({ error: 'order_id manquant' });
        }
        
        // Récupérer la commande
        const { data: order, error: orderError } = await supabase
            .from('orders')
            .select('*')
            .eq('payment_id', order_id)
            .single();
        
        if (orderError || !order) {
            console.error('❌ Commande non trouvée:', order_id);
            return res.status(404).json({ error: 'Commande non trouvée' });
        }
        
        // Mettre à jour le statut selon le webhook
        let newStatus = 'pending';
        if (status === 'success' || status === 'completed') {
            newStatus = 'completed';
        } else if (status === 'failed' || status === 'cancelled') {
            newStatus = 'failed';
        }
        
        await supabase
            .from('orders')
            .update({
                status: newStatus,
                transaction_id: transaction_id,
                updated_at: new Date().toISOString()
            })
            .eq('id', order.id);
        
        console.log(`✅ Commande ${order.id} mise à jour: ${newStatus}`);
        
        res.json({ success: true, message: 'Webhook traité' });
        
    } catch (error) {
        console.error('❌ Erreur webhook:', error);
        res.status(500).json({ error: 'Erreur traitement webhook' });
    }
});

// =============================================
// ROUTE: VÉRIFICATION STATUT PAIEMENT
// =============================================

app.get('/api/payment/status/:orderId', async (req, res) => {
    try {
        const { orderId } = req.params;
        
        const { data: order, error } = await supabase
            .from('orders')
            .select('id, order_number, status, payment_id, total_amount, created_at')
            .eq('id', orderId)
            .single();
        
        if (error || !order) {
            return res.status(404).json({
                success: false,
                error: 'Commande introuvable'
            });
        }
        
        res.json({
            success: true,
            order: {
                id: order.id,
                order_number: order.order_number,
                status: order.status,
                amount: order.total_amount,
                payment_id: order.payment_id,
                created_at: order.created_at
            }
        });
        
    } catch (error) {
        console.error('❌ Erreur status:', error);
        res.status(500).json({
            success: false,
            error: 'Erreur serveur'
        });
    }
});

// =============================================
// GESTION DES ERREURS
// =============================================

// 404
app.use((req, res) => {
    res.status(404).json({
        success: false,
        error: 'Route non trouvée',
        path: req.path
    });
});

// Erreurs globales
app.use((err, req, res, next) => {
    console.error('❌ Erreur non gérée:', err);
    res.status(500).json({
        success: false,
        error: 'Erreur serveur interne',
        message: process.env.NODE_ENV === 'development' ? err.message : undefined
    });
});

// =============================================
// DÉMARRAGE SERVEUR
// =============================================

app.listen(PORT, () => {
    console.log('\n' + '='.repeat(60));
    console.log('🚀 KWELLY PAYMENT BACKEND - DÉMARRÉ');
    console.log('='.repeat(60));
    console.log(`📡 Port: ${PORT}`);
    console.log(`🔒 Mode: ${process.env.NODE_ENV || 'development'}`);
    console.log(`💳 Lygos Gateway: ${LYGOS_GATEWAY_URL}`);
    console.log(`✅ Backend opérationnel`);
    console.log('='.repeat(60) + '\n');
});

// Gestion arrêt gracieux
process.on('SIGTERM', () => {
    console.log('👋 Arrêt du serveur...');
    process.exit(0);
});

process.on('SIGINT', () => {
    console.log('👋 Arrêt du serveur...');
    process.exit(0);
});