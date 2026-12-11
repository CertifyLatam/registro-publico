// CertifyLatam · Sello criptográfico de registros (Ed25519 + ML-DSA-65) — v0.5
// v0.5 (cuarta auditoría): el índice lleva «genesis» (huella del N° 1 de su cadena) y la página pública lo exige en todos los índices;
// verificador público sin opciones internas; normalización tipográfica; al menos una letra en los nombres.
// v0.4 (tercera auditoría): génesis del índice fijado en el verificador, lista blanca de texto ampliada para nombres reales,
// hoyChile robusto, validez del índice acotada a la vigencia de su clave.
// v0.3 aplica la segunda auditoría (10-12-2026): huellas fijadas dentro del verificador, esquema estricto de claves (falla cerrado),
// clave del índice evaluada en «ahora» y clave comprometida invalida todo su kid, índice con tope de 7 días, número correlativo y
// encadenado, índice monótono (sin regresiones de seq), texto NFC con lista blanca (sin bidi ni ancho cero), sitio como origen https,
// RUT con dígito verificador, «ahora» validado, vencimiento en hora de Chile y KDF con rango acotado al cifrar y descifrar.
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { argon2idAsync } from '@noble/hashes/argon2.js';

export const ALG = ['Ed25519', 'ML-DSA-65'];
export const ESTADOS = ['vigente', 'suspendida', 'revocada', 'vencida'];
export const MAX_DIAS_INDICE = 7;
const ENC = new TextEncoder();
const CTX = { registro: ENC.encode('CertifyLatam-registro-v1'), indice: ENC.encode('CertifyLatam-indice-v1') };
const LARGO = { edPub: 32, edFirma: 64, pqPub: 1952, pqFirma: 3309, semilla: 32 };
const KDF = { mMin: 65536, mMax: 262144, tMin: 3, tMax: 6, pMin: 1, pMax: 4 };

// ---------- utilidades
export function canon(v) {
	if (v === null || typeof v === 'boolean') return JSON.stringify(v);
	if (typeof v === 'number') { if (!Number.isSafeInteger(v) || Object.is(v, -0)) throw new Error('Solo enteros'); return String(v); }
	if (typeof v === 'string') { if (/[\uD800-\uDFFF]/.test(v.replace(/[\uD800-\uDBFF][\uDC00-\uDFFF]/g, ''))) throw new Error('Texto con sustituto suelto'); return JSON.stringify(v); }
	if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
	if (typeof v === 'object') {
		const ks = Object.keys(v);
		for (const k of ks) if (!/^[a-z0-9_]+$/.test(k) || k === '__proto__') throw new Error('Nombre de campo no permitido');
		return '{' + ks.sort().map(k => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
	}
	throw new Error('Tipo no admitido');
}
export const b64 = {
	enc: u8 => { let s = ''; for (const x of u8) s += String.fromCharCode(x); return btoa(s); },
	dec: (s, largo) => {
		if (typeof s !== 'string' || s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new Error('base64 no válido');
		const u = Uint8Array.from(atob(s), c => c.charCodeAt(0));
		if (b64.enc(u) !== s) throw new Error('base64 no canónico');
		if (largo !== undefined && u.length !== largo) throw new Error('largo inesperado');
		return u;
	},
};
export const hex = u8 => Array.from(u8, x => x.toString(16).padStart(2, '0')).join('');
const conPrefijo = (ctx, m) => { const o = new Uint8Array(ctx.length + 1 + m.length); o.set(ctx); o[ctx.length] = 0x0a; o.set(m, ctx.length + 1); return o; };
export const esFecha = s => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s) && !isNaN(Date.parse(s + 'T00:00:00Z')) && new Date(s + 'T00:00:00Z').toISOString().slice(0, 10) === s;
export const esInstante = s => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(s) && !isNaN(Date.parse(s)) && new Date(s).toISOString().replace('.000Z', 'Z') === s;
const masDias = (inst, d) => new Date(Date.parse(inst) + d * 86400000).toISOString().replace('.000Z', 'Z');
// Texto visible: NFC, sin espacios dobles ni al borde, solo letras latinas (con tildes, ü, ñ), dígitos y puntuación básica.
// Letras latinas (Latin-1 y Latin Extended-A, sin las que imitan otras: ı ĸ Ŀ ŀ ŉ ſ), dígitos y puntuación habitual en razones sociales y normas.
const L = 'A-Za-zÀ-ÖØ-öø-ÿĀ-İĲ-ķĹ-ľŁ-ňŊ-ž';
const P = ".,&'()\\/\\-°ª:;+%\"«»"; // ’ “ ” – º se normalizan antes (normalizarSolicitud) y no se aceptan firmados
const TEXTO_OK = new RegExp('^[' + L + '0-9' + P + ']+(?: [' + L + '0-9' + P + ']+)*$');
const TIENE_LETRA = new RegExp('[' + L + ']');
const esTexto = (s, min, max) => typeof s === 'string' && s.length >= min && s.length <= max && s.normalize('NFC') === s && TEXTO_OK.test(s) && TIENE_LETRA.test(s);
// Normaliza lo que suele venir de un copiar/pegar (sin cambiar el significado). El firmador muestra el resultado antes de firmar.
export function normalizarSolicitud(sol) {
	if (!sol || typeof sol !== 'object' || Array.isArray(sol)) return sol;
	const o = { ...sol };
	for (const k of ['razon_social', 'certificacion']) if (typeof o[k] === 'string') o[k] = o[k].normalize('NFC').replace(/\s+/g, ' ').replace(/[’‘]/g, "'").replace(/[“”]/g, '"').replace(/–/g, '-').replace(/º/g, '°').replace(/Ĳ/g, 'IJ').replace(/ĳ/g, 'ij').trim();
	if (typeof o.rut === 'string') o.rut = o.rut.replace(/\./g, '').toUpperCase();
	if (typeof o.sitio_autorizado === 'string') o.sitio_autorizado = o.sitio_autorizado.trim().toLowerCase().replace(/\/$/, '');
	return o;
}
export function rutValido(s) {
	if (typeof s !== 'string' || !/^\d{7,8}-[0-9K]$/.test(s)) return false;
	const [n, dv] = s.split('-'); let suma = 0, mul = 2;
	for (let i = n.length - 1; i >= 0; i--) { suma += Number(n[i]) * mul; mul = mul === 7 ? 2 : mul + 1; }
	const r = 11 - (suma % 11); return dv === (r === 11 ? '0' : r === 10 ? 'K' : String(r));
}
// Solo el origen: https://host, etiquetas DNS válidas, sin punycode, sin ruta ni puerto.
const esSitio = v => v === '' || (typeof v === 'string' && v.length <= 120 && /^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/.test(v) && !/(^|\.)xn--/.test(v.slice(8)));
// Fecha de hoy en Chile (los vencimientos se cuentan en hora de Chile y el día de vencimiento es inclusivo).
export function hoyChile(instante) {
	try {
		const p = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone: 'America/Santiago', year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(new Date(instante)).map(x => [x.type, x.value]));
		const d = p.year + '-' + p.month + '-' + p.day;
		return esFecha(d) ? d : '';
	} catch { return ''; }
}

// ---------- esquemas (lista blanca)
const ESQ_REGISTRO = {
	formato: v => v === 'cyl-registro-v1',
	alg: v => canon(v) === canon(ALG),
	kid: v => typeof v === 'string' && /^[a-z0-9]+(-[a-z0-9]+){0,5}$/.test(v) && v.length <= 40,
	seq: v => Number.isSafeInteger(v) && v >= 1,
	prev: v => v === '' || (typeof v === 'string' && /^[0-9a-f]{64}$/.test(v)),
	codigo: v => typeof v === 'string' && /^[A-Z0-9]{2,6}(-[A-Z0-9]{2,8}){1,4}$/.test(v),
	razon_social: v => esTexto(v, 2, 200),
	rut: rutValido,
	certificacion: v => esTexto(v, 2, 100),
	estado: v => ESTADOS.includes(v),
	emitida: esFecha,
	vence: esFecha,
	sitio_autorizado: esSitio,
	firmado_en: esInstante,
};
export const CAMPOS_SOLICITUD = ['codigo', 'razon_social', 'rut', 'certificacion', 'estado', 'emitida', 'vence', 'sitio_autorizado'];
const ESQ_ENTRADA = { codigo: ESQ_REGISTRO.codigo, seq: ESQ_REGISTRO.seq, estado: ESQ_REGISTRO.estado, hash: v => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v) };
const ESQ_INDICE = {
	formato: v => v === 'cyl-indice-v1',
	alg: ESQ_REGISTRO.alg,
	kid: ESQ_REGISTRO.kid,
	numero: v => Number.isSafeInteger(v) && v >= 1,
	prev_indice: ESQ_REGISTRO.prev,
	genesis: ESQ_REGISTRO.prev,
	emitido_en: esInstante,
	valido_hasta: esInstante,
	entradas: v => Array.isArray(v) && v.length <= 100000 && v.every(e => validar(e, ESQ_ENTRADA) === '') && v.every((e, i) => i === 0 || v[i - 1].codigo < e.codigo),
};
const ESQ_CLAVE = {
	kid: ESQ_REGISTRO.kid, alg: ESQ_REGISTRO.alg,
	ed25519: v => { try { b64.dec(v, LARGO.edPub); return true; } catch { return false; } },
	mldsa65: v => { try { b64.dec(v, LARGO.pqPub); return true; } catch { return false; } },
	no_antes: esInstante, no_despues: esInstante,
};
const OPC_CLAVE = { retirada_desde: esInstante, comprometida_desde: esInstante };
const ESQ_PRIV = { kid: ESQ_REGISTRO.kid, ed25519: v => { try { b64.dec(v, 32); return true; } catch { return false; } }, mldsa65: v => { try { b64.dec(v, 32); return true; } catch { return false; } } };
function validar(obj, esq, opc = {}) {
	if (!obj || typeof obj !== 'object' || Array.isArray(obj) || Object.getPrototypeOf(obj) !== Object.prototype) return 'no es un objeto';
	const ks = Object.keys(obj), es = Object.keys(esq);
	for (const k of ks) if (!es.includes(k) && !(k in opc)) return 'campo no permitido: ' + k;
	for (const k of es) { if (!Object.prototype.hasOwnProperty.call(obj, k)) return 'falta el campo: ' + k; if (!esq[k](obj[k])) return 'valor no válido en: ' + k; }
	for (const k of Object.keys(opc)) if (Object.prototype.hasOwnProperty.call(obj, k) && !opc[k](obj[k])) return 'valor no válido en: ' + k;
	return '';
}
function validarRegistro(reg) {
	const sin = { ...reg }; delete sin.firmas;
	const e = validar(sin, ESQ_REGISTRO); if (e) return e;
	if (reg.vence < reg.emitida) return 'vence antes de emitirse';
	if ((reg.seq === 1) !== (reg.prev === '')) return 'seq y prev no cuadran';
	return '';
}
// Solicitud exportada por el panel: SOLO los campos de negocio. Los campos de firma los pone el firmador.
export function validarSolicitud(sol) {
	if (!sol || typeof sol !== 'object' || Array.isArray(sol)) return 'no es un objeto';
	for (const k of Object.keys(sol)) if (!CAMPOS_SOLICITUD.includes(k)) return 'campo no permitido en la solicitud: ' + k;
	return validarRegistro({ ...sol, formato: 'cyl-registro-v1', alg: [...ALG], kid: 'x1', seq: 1, prev: '', firmado_en: '2026-01-01T00:00:00Z' });
}

// ---------- claves
function derivar(priv) {
	const sEd = b64.dec(priv.ed25519, LARGO.semilla), sPq = b64.dec(priv.mldsa65, LARGO.semilla);
	return { sEd, pq: ml_dsa65.keygen(sPq), pubEd: ed25519.getPublicKey(sEd) };
}
// La huella cubre la identidad Y la vigencia de la clave; el estado (retirada/comprometida) se publica aparte.
export function huella(pub) { return hex(sha256(ENC.encode(canon({ kid: pub.kid, alg: pub.alg, ed25519: pub.ed25519, mldsa65: pub.mldsa65, no_antes: pub.no_antes, no_despues: pub.no_despues })))); }
export function generarClaves(kid, vigencia) {
	if (!ESQ_REGISTRO.kid(kid)) throw new Error('kid no válido');
	if (!esInstante(vigencia.no_antes) || !esInstante(vigencia.no_despues) || vigencia.no_despues <= vigencia.no_antes) throw new Error('Vigencia de la clave no válida');
	const priv = { kid, ed25519: b64.enc(crypto.getRandomValues(new Uint8Array(32))), mldsa65: b64.enc(crypto.getRandomValues(new Uint8Array(32))) };
	const d = derivar(priv);
	return { privada: priv, publica: { kid, alg: [...ALG], ed25519: b64.enc(d.pubEd), mldsa65: b64.enc(d.pq.publicKey), no_antes: vigencia.no_antes, no_despues: vigencia.no_despues } };
}
// Lista de claves para verificar: esquema estricto y SOLO las que tienen una huella fijada. Falla cerrado.
function clavesConfiables(claves, huellas) {
	if (!Array.isArray(claves) || !Array.isArray(huellas) || !huellas.length) return { error: 'Faltan las claves o las huellas fijadas' };
	const kids = new Set();
	for (const c of claves) { const e = validar(c, ESQ_CLAVE, OPC_CLAVE); if (e) return { error: 'Lista de claves no válida (' + e + ')' }; if (kids.has(c.kid)) return { error: 'kid duplicado en la lista de claves' }; kids.add(c.kid); }
	return { lista: claves.filter(c => huellas.includes(huella(c))) };
}
function claveParaRegistro(cf, kid, firmadoEn) {
	const c = cf.lista.find(x => x.kid === kid);
	if (!c) return { error: 'Clave desconocida o no fijada' };
	if (c.comprometida_desde) return { error: 'Clave comprometida: todo lo firmado con ella queda sin efecto' };
	if (firmadoEn < c.no_antes || firmadoEn > c.no_despues) return { error: 'Firmado fuera de la vigencia de la clave' };
	if (c.retirada_desde && firmadoEn >= c.retirada_desde) return { error: 'Firmado después del retiro de la clave' };
	return { clave: c };
}
function claveParaIndice(cf, kid, ahora) {
	const c = cf.lista.find(x => x.kid === kid);
	if (!c) return { error: 'Clave del índice desconocida o no fijada' };
	if (c.comprometida_desde) return { error: 'Clave del índice comprometida' };
	if (ahora < c.no_antes || ahora > c.no_despues) return { error: 'La clave del índice no está vigente hoy' };
	if (c.retirada_desde && ahora >= c.retirada_desde) return { error: 'La clave del índice fue retirada' };
	return { clave: c };
}

// ---------- archivo de clave cifrado (Argon2id + AES-256-GCM; la cabecera es AAD)
function kdfOk(k) { return k && Number.isSafeInteger(k.m) && Number.isSafeInteger(k.t) && Number.isSafeInteger(k.p) && k.m >= KDF.mMin && k.m <= KDF.mMax && k.t >= KDF.tMin && k.t <= KDF.tMax && k.p >= KDF.pMin && k.p <= KDF.pMax; }
export function fraseOk(f) { return typeof f === 'string' && f.trim().length >= 30 && new Set(f.trim().toLowerCase().split(/\s+/)).size >= 6; }
export async function cifrarClave(priv, frase, kdf = { m: KDF.mMin, t: KDF.tMin, p: 1 }) {
	if (!fraseOk(frase)) throw new Error('La frase debe tener al menos 6 palabras distintas y 30 caracteres');
	if (!kdfOk(kdf)) throw new Error('Parámetros de cifrado fuera de rango');
	if (validar(priv, ESQ_PRIV)) throw new Error('Clave privada no válida');
	const sal = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
	const d = derivar(priv);
	const cab = { formato: 'cyl-clave-cifrada-v1', kid: priv.kid, pub_ed25519: b64.enc(d.pubEd), pub_mldsa65: b64.enc(d.pq.publicKey), kdf: { alg: 'argon2id', m: kdf.m, t: kdf.t, p: kdf.p, sal: b64.enc(sal) }, cifrado: { alg: 'AES-256-GCM', iv: b64.enc(iv) } };
	const k = await claveAes(frase, cab.kdf);
	const pt = ENC.encode(canon(priv));
	const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ENC.encode(canon(cab)) }, k, pt));
	pt.fill(0);
	return JSON.stringify({ ...cab, ct: b64.enc(ct) }, null, 1);
}
async function claveAes(frase, kdf) {
	const raw = await argon2idAsync(ENC.encode(frase.normalize('NFC')), b64.dec(kdf.sal, 16), { m: kdf.m, t: kdf.t, p: kdf.p, dkLen: 32 });
	const k = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
	raw.fill(0);
	return k;
}
// Devuelve la clave privada solo si su clave pública coincide con una entrada de «claves» cuya huella es la fijada.
export async function descifrarClave(texto, frase, clavePublicaFijada) {
	let o; try { o = JSON.parse(texto); } catch { throw new Error('Archivo de clave no reconocido'); }
	const { ct, ...cab } = o || {};
	if (cab.formato !== 'cyl-clave-cifrada-v1' || !cab.kdf || cab.kdf.alg !== 'argon2id' || !cab.cifrado || cab.cifrado.alg !== 'AES-256-GCM') throw new Error('Archivo de clave no reconocido');
	if (!kdfOk(cab.kdf)) throw new Error('Parámetros de cifrado fuera de rango');
	if (!clavePublicaFijada || cab.kid !== clavePublicaFijada.kid || cab.pub_ed25519 !== clavePublicaFijada.ed25519 || cab.pub_mldsa65 !== clavePublicaFijada.mldsa65) throw new Error('Este archivo no corresponde a la clave de la huella publicada');
	const k = await claveAes(frase, cab.kdf);
	let pt;
	try { pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64.dec(cab.cifrado.iv, 12), additionalData: ENC.encode(canon(cab)) }, k, b64.dec(ct))); }
	catch { throw new Error('Frase incorrecta o archivo alterado'); }
	let priv; try { priv = JSON.parse(new TextDecoder().decode(pt)); } finally { pt.fill(0); }
	if (validar(priv, ESQ_PRIV) || priv.kid !== cab.kid) throw new Error('El archivo no es coherente');
	const d = derivar(priv);
	if (b64.enc(d.pubEd) !== cab.pub_ed25519 || b64.enc(d.pq.publicKey) !== cab.pub_mldsa65) throw new Error('El archivo no es coherente');
	return priv;
}

// ---------- firma y verificación de bajo nivel
function firmarBytes(ctx, m, priv) {
	const d = derivar(priv);
	return { ed25519: b64.enc(ed25519.sign(conPrefijo(ctx, m), d.sEd)), mldsa65: b64.enc(ml_dsa65.sign(m, d.pq.secretKey, { context: ctx })) };
}
function verificarBytes(ctx, m, firmas, pub) {
	if (!firmas || typeof firmas !== 'object' || canon(Object.keys(firmas).sort()) !== canon(['ed25519', 'mldsa65'])) return 'Firmas incompletas';
	const okEd = ed25519.verify(b64.dec(firmas.ed25519, LARGO.edFirma), conPrefijo(ctx, m), b64.dec(pub.ed25519, LARGO.edPub), { zip215: false });
	const okPq = ml_dsa65.verify(b64.dec(firmas.mldsa65, LARGO.pqFirma), m, b64.dec(pub.mldsa65, LARGO.pqPub), { context: ctx });
	return okEd && okPq ? '' : 'Firma no válida' + (!okEd && !okPq ? ' (ambas)' : !okEd ? ' (Ed25519)' : ' (ML-DSA-65)');
}
const sinFirmas = o => { const r = { ...o }; delete r.firmas; return r; };
export const mensaje = o => ENC.encode(canon(sinFirmas(o)));
export const hashRegistro = o => hex(sha256(mensaje(o)));
export const hashIndice = o => hex(sha256(mensaje(o)));

// ---------- verificación (página pública y firmador). Nunca lanza.
// verificarIndice: índice firmado por una clave fijada, vigente HOY, con validez ≤ 7 días y no vencido.
export function verificarIndice(texto, claves, huellas, ahora, { genesis, interno } = {}) {
	try {
		if (!esInstante(ahora)) return { error: 'Fecha actual no válida' };
		if (typeof texto !== 'string' || texto.length > 20000000) return { error: 'Índice ausente' };
		const o = JSON.parse(texto);
		if (canon(o) !== texto) return { error: 'Índice no canónico' };
		const e = validar(sinFirmas(o), ESQ_INDICE); if (e) return { error: 'Índice: ' + e };
		if (!(o.emitido_en < o.valido_hasta && o.valido_hasta <= masDias(o.emitido_en, MAX_DIAS_INDICE))) return { error: 'Índice con vigencia no permitida' };
		if ((o.numero === 1) !== (o.prev_indice === '') || (o.numero === 1) !== (o.genesis === '')) return { error: 'Índice mal encadenado' };
		// Génesis fijado: la página pública solo acepta un índice N° 1 cuya huella esté incrustada en su código (evita «reinicios»).
		if (!interno) {
			if (!Array.isArray(genesis) || !genesis.length || !genesis.every(g => /^[0-9a-f]{64}$/.test(g))) return { error: 'Falta la huella del índice génesis' };
			if (!genesis.includes(o.numero === 1 ? hashIndice(o) : o.genesis)) return { error: 'Índice de una cadena no reconocida' };
		}
		const cf = clavesConfiables(claves, huellas); if (cf.error) return { error: cf.error };
		const k = claveParaIndice(cf, o.kid, ahora); if (k.error) return { error: k.error };
		const f = verificarBytes(CTX.indice, mensaje(o), o.firmas, k.clave); if (f) return { error: 'Índice: ' + f };
		if (ahora < o.emitido_en) return { error: 'Índice con fecha futura' };
		if (ahora > o.valido_hasta) return { error: 'Índice vencido' };
		return { indice: o };
	} catch { return { error: 'Índice malformado' }; }
}
// verificarRegistro: { firmaValida, estadoMostrado, motivo, registro, indice }.
// Nunca muestra «vigente» sin un índice vigente que respalde exactamente este registro.
export function verificarRegistro(texto, claves, huellas, { codigo, indiceTexto, ahora, sinIndice, genesis } = {}) {
	const no = motivo => ({ firmaValida: false, estadoMostrado: 'no verificable', motivo });
	const nc = (motivo, o, ix) => ({ firmaValida: true, estadoMostrado: 'no se puede confirmar el estado actual', motivo, registro: o, indice: ix });
	try {
		if (typeof texto !== 'string' || texto.length > 20000) return no('Registro vacío o demasiado grande');
		const o = JSON.parse(texto);
		if (canon(o) !== texto) return no('El registro no está en forma canónica');
		const e = validarRegistro(o); if (e) return no('Registro no válido: ' + e);
		if (typeof codigo !== 'string' || o.codigo !== codigo) return no('El registro no corresponde al código consultado');
		const cf = clavesConfiables(claves, huellas); if (cf.error) return no(cf.error);
		const k = claveParaRegistro(cf, o.kid, o.firmado_en); if (k.error) return no(k.error);
		const f = verificarBytes(CTX.registro, mensaje(o), o.firmas, k.clave); if (f) return no(f);
		if (sinIndice) return { firmaValida: true, estadoMostrado: o.estado, motivo: 'Firmas válidas', registro: o };
		if (!esInstante(ahora)) return nc('Fecha actual no válida', o);
		const ix = verificarIndice(indiceTexto, claves, huellas, ahora, { genesis });
		if (ix.error) return nc(ix.error, o);
		const en = ix.indice.entradas.find(x => x.codigo === o.codigo);
		if (!en) return nc('El código no figura en el índice', o, ix.indice);
		if (o.seq > en.seq) return nc('El índice aún no incluye esta versión', o, ix.indice);
		if (o.seq < en.seq) return nc('Existe una versión más reciente de este registro', o, ix.indice);
		if (en.hash !== hashRegistro(o) || en.estado !== o.estado) return no('El registro no coincide con el índice');
		if (o.firmado_en > ix.indice.emitido_en) return no('El registro es posterior al índice');
		const hoy = hoyChile(ahora);
		if (!hoy) return nc('No se pudo calcular la fecha en Chile', o, ix.indice);
		let estado = o.estado;
		if (estado === 'vigente' && hoy > o.vence) estado = 'vencida';
		if (estado === 'vigente' && hoy < o.emitida) return nc('La certificación aún no comienza', o, ix.indice);
		return { firmaValida: true, estadoMostrado: estado, motivo: 'Estado según el índice del ' + hoyChile(ix.indice.emitido_en) + ', válido hasta el ' + hoyChile(ix.indice.valido_hasta) + '. Un cambio posterior puede tardar hasta esa fecha en verse.', registro: o, indice: ix.indice };
	} catch { return no('Datos malformados'); }
}

// ---------- preparar y firmar (firmador local)
// prepararRegistro: arma el registro final a partir de la solicitud y del índice vigente verificado; no firma.
export function prepararRegistro(solOriginal, indiceObj, registroAnteriorTexto, claves, huellas, kid, ahora) {
	const sol = normalizarSolicitud(solOriginal);
	const e = validarSolicitud(sol); if (e) throw new Error('Solicitud no válida: ' + e);
	let seq = 1, prev = '', anterior = null;
	const en = indiceObj ? indiceObj.entradas.find(x => x.codigo === sol.codigo) : null;
	if (en) {
		if (!registroAnteriorTexto) throw new Error('Este código ya existe en el índice: carga su versión anterior firmada (versión ' + en.seq + ')');
		const v = verificarRegistro(registroAnteriorTexto, claves, huellas, { codigo: sol.codigo, sinIndice: true });
		if (!v.firmaValida) throw new Error('La versión anterior no es válida: ' + v.motivo);
		if (v.registro.seq !== en.seq || hashRegistro(v.registro) !== en.hash) throw new Error('La versión anterior cargada no es la que figura en el índice');
		seq = en.seq + 1; prev = en.hash; anterior = v.registro;
	} else if (registroAnteriorTexto) throw new Error('El código no figura en el índice: no corresponde cargar una versión anterior');
	const r = { ...sol, formato: 'cyl-registro-v1', alg: [...ALG], kid, seq, prev, firmado_en: ahora };
	const e2 = validarRegistro(r); if (e2) throw new Error('Registro no válido: ' + e2);
	return { registro: r, anterior };
}
export function firmarRegistro(registroPreparado, priv, claves, huellas) {
	const e = validarRegistro(registroPreparado); if (e) throw new Error('Registro no válido: ' + e);
	if (registroPreparado.kid !== priv.kid) throw new Error('El kid no coincide con la clave');
	const texto = canon({ ...sinFirmas(registroPreparado), firmas: firmarBytes(CTX.registro, mensaje(registroPreparado), priv) });
	const v = verificarRegistro(texto, claves, huellas, { codigo: registroPreparado.codigo, sinIndice: true });
	if (!v.firmaValida) throw new Error('La autoverificación falló: ' + v.motivo);
	return texto;
}
// Índice anterior para el firmador: puede estar vencido, pero su firma debe ser válida a la fecha en que se emitió,
// su clave no puede estar comprometida y no puede tener fecha futura.
export const genesisDe = ix => ix.numero === 1 ? hashIndice(ix) : ix.genesis;
export function indiceAnteriorConfiable(texto, claves, huellas, ahora, genesisEsperado) {
	if (!esInstante(ahora)) throw new Error('Fecha actual no válida');
	let o; try { o = JSON.parse(texto); } catch { throw new Error('El índice anterior no es un JSON válido'); }
	const v = verificarIndice(texto, claves, huellas, o && esInstante(o.emitido_en) ? o.emitido_en : 'x', { interno: true });
	if (v.error) throw new Error('El índice anterior no es válido: ' + v.error);
	const kh = claveParaIndice(clavesConfiables(claves, huellas), v.indice.kid, ahora);
	if (kh.error && !/no está vigente hoy|retirada/.test(kh.error)) throw new Error('El índice anterior no es confiable: ' + kh.error);
	if (v.indice.emitido_en > ahora) throw new Error('El índice anterior tiene fecha futura');
	if (!genesisEsperado || genesisDe(v.indice) !== genesisEsperado) throw new Error('El índice base no pertenece a la cadena de la huella génesis indicada');
	return v.indice;
}
// prepararIndice: parte del índice anterior verificado; agrega o actualiza entradas; rechaza regresiones y bifurcaciones.
export function prepararIndice(indiceAnteriorTexto, registrosTexto, claves, huellas, kid, ahora, dias = MAX_DIAS_INDICE, genesisEsperado) {
	if (!esInstante(ahora)) throw new Error('Fecha actual no válida');
	if (!(Number.isSafeInteger(dias) && dias >= 1 && dias <= MAX_DIAS_INDICE)) throw new Error('La vigencia del índice debe ser de 1 a ' + MAX_DIAS_INDICE + ' días');
	let base = new Map(), numero = 1, prev = '', anterior = null, gen = '';
	if (indiceAnteriorTexto) {
		anterior = indiceAnteriorConfiable(indiceAnteriorTexto, claves, huellas, ahora, genesisEsperado);
		gen = genesisDe(anterior);
		const v = { indice: anterior }; numero = v.indice.numero + 1; prev = hashIndice(v.indice);
		for (const e of v.indice.entradas) base.set(e.codigo, { ...e });
	}
	const cambios = [];
	const vistos = new Set();
	for (const t of registrosTexto) {
		let pre; try { pre = JSON.parse(t); } catch { throw new Error('Uno de los registros elegidos no es un JSON válido'); }
		const v = verificarRegistro(t, claves, huellas, { codigo: pre && pre.codigo, sinIndice: true });
		if (!v.firmaValida) throw new Error('Registro no válido (' + (pre && pre.codigo) + '): ' + v.motivo);
		const r = v.registro;
		if (vistos.has(r.codigo)) throw new Error('Hay dos registros para ' + r.codigo + ': deja solo el más reciente');
		vistos.add(r.codigo);
		if (r.firmado_en > ahora) throw new Error('El registro ' + r.codigo + ' tiene fecha futura');
		const h = hashRegistro(r), act = base.get(r.codigo);
		if (act) {
			if (r.seq < act.seq) throw new Error(r.codigo + ': la versión ' + r.seq + ' es anterior a la del índice (' + act.seq + ')');
			if (r.seq === act.seq) { if (h !== act.hash) throw new Error(r.codigo + ': misma versión con contenido distinto'); continue; }
			if (r.seq !== act.seq + 1 || r.prev !== act.hash) throw new Error(r.codigo + ': la versión ' + r.seq + ' no continúa la del índice (' + act.seq + ')');
		} else if (r.seq !== 1) throw new Error(r.codigo + ': un código nuevo debe partir en la versión 1');
		cambios.push({ codigo: r.codigo, antes: act ? act.estado + ' (v' + act.seq + ')' : 'nuevo', despues: r.estado + ' (v' + r.seq + ')' });
		base.set(r.codigo, { codigo: r.codigo, seq: r.seq, estado: r.estado, hash: h });
	}
	const entradas = [...base.values()].sort((a, b) => a.codigo < b.codigo ? -1 : 1);
	// La validez no puede superar la vigencia ni el retiro de la clave que firma.
	const cf = clavesConfiables(claves, huellas); if (cf.error) throw new Error(cf.error);
	const kc = claveParaIndice(cf, kid, ahora); if (kc.error) throw new Error('Clave para firmar el índice: ' + kc.error);
	let hasta = masDias(ahora, dias);
	for (const tope of [kc.clave.no_despues, kc.clave.retirada_desde]) if (tope && tope < hasta) hasta = tope;
	if (hasta <= ahora) throw new Error('La clave vence o se retira de inmediato: usa la clave nueva');
	const ix = { formato: 'cyl-indice-v1', alg: [...ALG], kid, numero, prev_indice: prev, genesis: gen, emitido_en: ahora, valido_hasta: hasta, entradas };
	const e = validar(ix, ESQ_INDICE); if (e) throw new Error('Índice no válido: ' + e);
	return { indice: ix, cambios, anterior, arrastradas: entradas.length - cambios.length, baseVencida: !!(anterior && anterior.valido_hasta < ahora) };
}
export function firmarIndice(indicePreparado, priv, claves, huellas) {
	if (indicePreparado.kid !== priv.kid) throw new Error('El kid no coincide con la clave');
	const texto = canon({ ...sinFirmas(indicePreparado), firmas: firmarBytes(CTX.indice, mensaje(indicePreparado), priv) });
	const v = verificarIndice(texto, claves, huellas, indicePreparado.emitido_en, { interno: true });
	if (v.error) throw new Error('La autoverificación del índice falló: ' + v.error);
	return texto;
}

// ---------- única función para la página pública: claves, huellas y génesis incrustados; «ahora» del reloj del visitante; sin opciones.
export function crearVerificadorPublico({ claves, huellas, genesis }) {
	if (!Array.isArray(genesis) || !genesis.length || !genesis.every(g => /^[0-9a-f]{64}$/.test(g)) || !Array.isArray(huellas) || !huellas.length) throw new Error('Configuración del verificador no válida');
	const C = JSON.parse(JSON.stringify(claves)), Hh = [...huellas], G = [...genesis];
	return Object.freeze((registroTexto, indiceTexto, codigo) => verificarRegistro(registroTexto, C, Hh, { codigo, indiceTexto, genesis: G, ahora: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z') }));
}
