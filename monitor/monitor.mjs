// Monitor de la cadena de índices de CertifyLatam.
// Revisa que los índices publicados en este repositorio formen una sola cadena válida (sin saltos ni bifurcaciones),
// que el último no esté vencido y que el sitio certifylatam.com sirva exactamente el mismo índice (sin «retrocesos»).
// Si algo falla, termina con error: GitHub Actions marca la ejecución como fallida y avisa por correo.
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as F from './firma-cyl.mjs';

const RAIZ = join(dirname(fileURLToPath(import.meta.url)), '..');
const SITIO = process.env.CYL_SITIO || 'https://certifylatam.com';
const ahora = process.env.CYL_AHORA || new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
const problemas = [], avisos = [];
const leer = p => readFileSync(join(RAIZ, p), 'utf8');

const conf = JSON.parse(leer('confianza.json'));
const claves = JSON.parse(leer('claves-publicas.json'));
const huellas = conf.huellas || [], genesis = conf.genesis || [];
// Antes del lanzamiento (confianza.json sin «lanzado»), un registro vacío es normal. Después, es un error.
// Sin historial completo no se puede revisar nada: falla.
try { if (execFileSync('git', ['-C', RAIZ, 'rev-parse', '--is-shallow-repository'], { encoding: 'utf8' }).trim() !== 'false') { console.log('PROBLEMA: el clon es superficial; usa fetch-depth: 0.'); process.exit(1); } } catch { console.log('PROBLEMA: no se pudo leer el historial de git.'); process.exit(1); }
// Una vez lanzado, nunca se puede volver atrás: si alguna versión de confianza.json tuvo «lanzado», falla.
if (!conf.lanzado) { const hist = execFileSync('git', ['-C', RAIZ, 'log', '-m', '-p', '--format=', '--', 'confianza.json'], { encoding: 'utf8' }); if (/^[-+].*"lanzado"\s*:\s*true/m.test(hist)) { console.log('PROBLEMA: confianza.json estuvo «lanzado» y ahora no lo está.'); process.exit(1); } }
if (!huellas.length) { if (conf.lanzado) { console.log('PROBLEMA: confianza.json no tiene huellas.'); process.exit(1); } console.log('Aún no hay claves publicadas: nada que revisar.'); process.exit(0); }
// Historial: los índices publicados nunca se borran, modifican ni renombran.
try {
	const h = execFileSync('git', ['-C', RAIZ, 'log', '-m', '--diff-filter=DMRT', '--name-status', '--format=@%H %ad', '--date=short', '--', 'indices'], { encoding: 'utf8' }).trim();
	// Correcciones documentadas en confianza.json («historial_corregido»): un cambio de un archivo en un commit exacto, con su motivo.
	// Solo se aceptan modificaciones (M), nunca borrados ni renombres, y se informan siempre como aviso.
	const corr = Array.isArray(conf.historial_corregido) ? conf.historial_corregido : [];
	const quedan = [];
	let actual = '';
	for (const l of h ? h.split('\n') : []) {
		if (l.startsWith('@')) { actual = l.slice(1); continue; }
		if (!l.trim()) continue;
		const [st, ...rest] = l.split('\t'); const arch = rest.join('\t'); const sha = actual.split(' ')[0];
		const e = st === 'M' && corr.find(c => c && c.commit === sha && c.archivo === arch && typeof c.motivo === 'string' && c.motivo.length >= 20);
		if (e) avisos.push('Corrección documentada en ' + arch + ' (commit ' + sha.slice(0, 7) + '): ' + e.motivo);
		else quedan.push(actual.slice(0, 7) + actual.slice(40) + '  ' + l);
	}
	if (quedan.length) problemas.push('Se borró, modificó o renombró un índice ya publicado:\n' + quedan.join('\n'));
	const c = execFileSync('git', ['-C', RAIZ, 'log', '--format=%h %ad %s', '--date=short', '-n', '5', '--', 'confianza.json', 'claves-publicas.json'], { encoding: 'utf8' }).trim();
	if (c) avisos.push('Últimos cambios en claves o huellas (revisa que sean tuyos):\n' + c);
} catch { problemas.push('No se pudo revisar el historial de git (¿falta fetch-depth: 0?)'); }
for (const c of claves) if (!huellas.includes(F.huella(c)) && !c.retirada_desde && !c.comprometida_desde) avisos.push('La clave ' + c.kid + ' no tiene su huella en confianza.json');

const archivos = existsSync(join(RAIZ, 'indices')) ? readdirSync(join(RAIZ, 'indices')).filter(n => n.endsWith('.json')).sort() : [];
if (!archivos.length) { if (conf.lanzado) { console.log('PROBLEMA: no hay índices publicados.'); process.exit(1); } console.log('Aún no hay índices publicados.'); process.exit(0); }
let anterior = null, gen = null, ultimoTexto = null, ultimo = null;
for (const [i, n] of archivos.entries()) {
	const m = /^indice-(\d{6})\.json$/.exec(n);
	if (!m) { problemas.push('Nombre de archivo no válido: ' + n); continue; }
	const texto = leer(join('indices', n));
	let o; try { o = JSON.parse(texto); } catch { problemas.push(n + ': no es JSON'); continue; }
	if (o.numero !== Number(m[1])) problemas.push(n + ': el nombre no coincide con su número (' + o.numero + ')');
	if (o.numero !== i + 1) problemas.push(n + ': salto en la numeración (se esperaba el N° ' + (i + 1) + ')');
	// Firma válida a la fecha de emisión y génesis fijado.
	const v = F.verificarIndice(texto, claves, huellas, o.emitido_en, { genesis });
	if (v.error) problemas.push(n + ': ' + v.error);
	if (anterior) {
		if (o.prev_indice !== F.hashIndice(anterior)) problemas.push(n + ': no encadena con el índice anterior (bifurcación)');
		if (o.genesis !== gen) problemas.push(n + ': declara otro génesis');
		if (o.emitido_en < anterior.emitido_en) problemas.push(n + ': fecha anterior al índice previo');
		const prev = new Map(anterior.entradas.map(e => [e.codigo, e]));
		for (const e of o.entradas) { const p = prev.get(e.codigo); if (p && e.seq < p.seq) problemas.push(n + ': ' + e.codigo + ' retrocede de la versión ' + p.seq + ' a la ' + e.seq); }
		for (const p of anterior.entradas) if (!o.entradas.some(e => e.codigo === p.codigo)) problemas.push(n + ': desaparece el código ' + p.codigo);
	} else gen = F.hashIndice(o);
	anterior = o; ultimo = o; ultimoTexto = texto;
}
if (ultimo && ultimo.valido_hasta < ahora) problemas.push('El último índice (N° ' + ultimo.numero + ') venció el ' + ultimo.valido_hasta + ': firma y publica uno nuevo.');
else if (ultimo && Date.parse(ultimo.valido_hasta) - Date.parse(ahora) < 2 * 86400000) avisos.push('El índice N° ' + ultimo.numero + ' vence el ' + ultimo.valido_hasta + '.');

// Comparación con el sitio.
try {
	const r = await fetch(SITIO + '/?cyl_sello=indice', { headers: { 'cache-control': 'no-cache' } });
	const t = await r.text();
	if (!r.ok) problemas.push('El sitio no entrega el índice (HTTP ' + r.status + ')');
	else if (t !== ultimoTexto) {
		let s; try { s = JSON.parse(t); } catch { s = null; }
		if (!s) problemas.push('El sitio entrega un índice ilegible');
		else if (s.numero < ultimo.numero) problemas.push('RETROCESO: el sitio entrega el índice N° ' + s.numero + ' y el último publicado es el N° ' + ultimo.numero + '. Posible manipulación del sitio.');
		else if (s.numero > ultimo.numero) problemas.push('El sitio tiene el índice N° ' + s.numero + ', que no está en este registro: súbelo a la carpeta indices.');
		else problemas.push('BIFURCACIÓN: el sitio y este registro tienen distinto índice N° ' + s.numero + '.');
	}
	// La página verificadora del sitio debe ser exactamente la publicada aquí (hash) y estar aislada.
	if (conf.verificador_sha256) {
		const rv = await fetch(SITIO + '/?cyl_verificar=1', { headers: { 'cache-control': 'no-cache' } });
		const html = Buffer.from(await rv.arrayBuffer());
		const hv = createHash('sha256').update(html).digest('hex');
		if (hv !== conf.verificador_sha256) problemas.push('La página verificadora del sitio cambió (SHA-256 ' + hv + ', publicado ' + conf.verificador_sha256 + ').');
		const csp = rv.headers.get('content-security-policy') || '';
		if (!/frame-ancestors 'none'/.test(csp) || (rv.headers.get('cross-origin-opener-policy') || '') !== 'same-origin') problemas.push('La página verificadora del sitio no está aislada (faltan frame-ancestors o COOP).');
	} else if (conf.lanzado) problemas.push('confianza.json no tiene el SHA-256 de la página verificadora.');
	// Cada registro citado por el último índice debe estar en el sitio y coincidir.
	const todas = ultimo ? ultimo.entradas : [];
	if (todas.length > 500) avisos.push('Se revisan 500 de ' + todas.length + ' registros (rotan cada día).');
	const desde = todas.length > 500 ? (Math.floor(Date.parse(ahora) / 86400000) * 500) % todas.length : 0;
	for (const e of [...todas.slice(desde), ...todas.slice(0, desde)].slice(0, 500)) {
		const rr = await fetch(SITIO + '/?cyl_sello=registro&codigo=' + encodeURIComponent(e.codigo));
		const tx = rr.ok ? await rr.text() : '';
		const vr = F.verificarRegistro(tx, claves, huellas, { codigo: e.codigo, indiceTexto: ultimoTexto, ahora: ultimo.emitido_en, genesis });
		if (!vr.firmaValida || !vr.registro || vr.registro.seq !== e.seq) problemas.push('El registro ' + e.codigo + ' que entrega el sitio no coincide con el índice (' + (vr.motivo || 'HTTP ' + rr.status) + ')');
	}
} catch (x) { problemas.push('No se pudo consultar el sitio: ' + x.message); }

// Tercer canal: si confianza.json indica un nombre DNS, cada huella vigente debe publicarse ahí como TXT «v=cyl1 huella=<64 hex>».
// Node no valida DNSSEC: este control vale más si el dominio tiene DNSSEC activado. Al rotar claves, publicar primero en el DNS.
if (conf.dns !== undefined) {
	if (typeof conf.dns !== 'string' || !/^[a-z0-9_.-]+$/i.test(conf.dns)) problemas.push('confianza.json: «dns» no es un nombre DNS válido.');
	else {
		const { promises: dns } = await import('node:dns');
		const consultar = async () => {
			let ultimo;
			for (const servidores of [null, ['1.1.1.1'], ['8.8.8.8']]) {
				const r = new dns.Resolver({ timeout: 5000, tries: 2 }); if (servidores) r.setServers(servidores);
				try { return await r.resolveTxt(conf.dns); }
				catch (x) { ultimo = x; if (x.code === 'ENOTFOUND' || x.code === 'ENODATA') throw x; }
			}
			throw ultimo;
		};
		try {
			const txt = (await consultar()).map(p => p.join(''));
			const enDns = new Set();
			for (const t of txt) {
				if (!/^v=cyl1(\s|$)/i.test(t)) continue;
				const m = /^v=cyl1 huella=([0-9a-f]{64})$/.exec(t);
				if (!m) { problemas.push('Registro DNS cyl1 mal formado en ' + conf.dns + ': «' + t + '».'); continue; }
				enDns.add(m[1]);
			}
			for (const h of huellas) if (!enDns.has(h)) problemas.push('El DNS (' + conf.dns + ') no publica la huella ' + h + '.');
			for (const h of enDns) if (!huellas.includes(h)) problemas.push('El DNS (' + conf.dns + ') publica una huella que no está en confianza.json: ' + h + '.');
		} catch (x) { problemas.push('No se pudo leer el registro DNS ' + conf.dns + ' (' + (x.code || x.message) + ').'); }
	}
}

for (const a of avisos) console.log('AVISO: ' + a);
if (problemas.length) { for (const p of problemas) console.log('PROBLEMA: ' + p); process.exit(1); }
console.log('Cadena correcta: ' + archivos.length + ' índice(s); el último (N° ' + ultimo.numero + ') vale hasta ' + ultimo.valido_hasta + ' y coincide con el sitio.');
