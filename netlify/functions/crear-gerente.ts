import type { Config } from '@netlify/functions'
import { createClient } from '@supabase/supabase-js'
import { randomInt } from 'node:crypto'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const CORREO = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const sinSesion = { auth: { persistSession: false, autoRefreshToken: false } }

const responder = (status: number, cuerpo: object) =>
  Response.json(cuerpo, { status, headers: { 'Cache-Control': 'no-store' } })

// Contraseña temporal sin caracteres que se confunden (0/O, 1/l/I).
function generarClave(largo = 14) {
  const letras = 'ABCDEFGHJKMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'
  return Array.from({ length: largo }, () => letras[randomInt(letras.length)]).join('')
}

export default async (req: Request) => {
  if (req.method !== 'POST') return responder(405, { error: 'Método no permitido.' })

  const url = process.env.VITE_SUPABASE_URL
  const publica = process.env.VITE_SUPABASE_PUBLISHABLE_KEY
  const secreta = process.env.SUPABASE_SECRET_KEY
  if (!url || !publica || !secreta) {
    return responder(500, { error: 'Faltan variables de entorno de Supabase en Netlify.' })
  }

  const token = req.headers.get('authorization')?.match(/^Bearer (.+)$/i)?.[1]
  if (!token) return responder(401, { error: 'Inicia sesión de nuevo.' })

  // 1. Quien llama debe ser administrador. La base de datos valida el token y decide.
  const comoUsuario = createClient(url, publica, {
    ...sinSesion,
    global: { headers: { Authorization: `Bearer ${token}` } },
  })
  const { data: esAdmin, error: errorAdmin } = await comoUsuario.rpc('es_admin')
  if (errorAdmin || esAdmin !== true) {
    return responder(403, { error: 'Solo un administrador puede crear gerentes.' })
  }

  // 2. Validar los datos recibidos.
  const cuerpo = (await req.json().catch(() => null)) as Record<string, unknown> | null
  const negocioId = String(cuerpo?.negocioId ?? '')
  const nombre = String(cuerpo?.nombre ?? '').trim()
  const correo = String(cuerpo?.correo ?? '').trim().toLowerCase()
  if (!UUID.test(negocioId)) return responder(400, { error: 'El negocio no es válido.' })
  if (nombre.length < 2 || nombre.length > 120) return responder(400, { error: 'Escribe el nombre del gerente.' })
  if (!CORREO.test(correo) || correo.length > 254) return responder(400, { error: 'El correo no es válido.' })

  // 3. Crear la cuenta con la clave secreta (solo existe en el servidor).
  const servicio = createClient(url, secreta, sinSesion)

  const { data: negocio, error: errorNegocio } = await servicio
    .from('negocios').select('id').eq('id', negocioId).maybeSingle()
  if (errorNegocio) return responder(500, { error: 'No se pudo consultar el negocio.' })
  if (!negocio) return responder(404, { error: 'Ese negocio ya no existe.' })

  const { data: actual, error: errorActual } = await servicio
    .from('perfiles').select('id').eq('negocio_id', negocioId).eq('rol', 'gerente').maybeSingle()
  if (errorActual) return responder(500, { error: 'No se pudo consultar el gerente.' })
  if (actual) return responder(409, { error: 'Este negocio ya tiene un gerente.' })

  const clave = generarClave()
  const { data: creado, error: errorCrear } = await servicio.auth.admin.createUser({
    email: correo,
    password: clave,
    email_confirm: true,
    user_metadata: { full_name: nombre },
  })
  if (errorCrear || !creado.user) {
    if (errorCrear?.code === 'email_exists') {
      return responder(409, { error: 'Ya existe una cuenta con ese correo. Usa otro.' })
    }
    console.error('createUser:', errorCrear?.message)
    return responder(500, { error: 'No se pudo crear la cuenta.' })
  }

  const { error: errorPerfil } = await servicio.from('perfiles').insert({
    id: creado.user.id,
    correo,
    nombre,
    rol: 'gerente',
    negocio_id: negocioId,
  })
  if (errorPerfil) {
    // No dejar una cuenta a medias.
    await servicio.auth.admin.deleteUser(creado.user.id)
    console.error('perfil:', errorPerfil.message)
    return responder(errorPerfil.code === '23505' ? 409 : 500, { error: 'No se pudo asignar el gerente al negocio.' })
  }

  return responder(201, { correo, claveTemporal: clave })
}

export const config: Config = { path: '/api/crear-gerente' }
