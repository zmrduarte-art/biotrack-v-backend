import os
from datetime import date, datetime, timezone
from typing import List, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy.orm import Session

from database import Base, SessionLocal, engine, get_db
from models import (
    AuditoriaLog,
    EquipoRefrigeracion,
    Insumo,
    Lote,
    MovimientoInventario,
    RegistroTemperatura,
    Rol,
    Usuario,
)
from schemas import (
    AuditoriaOut,
    DespachoFEFORequest,
    EquipoCreate,
    EquipoOut,
    InsumoCreate,
    InsumoOut,
    LiberarCuarentenaRequest,
    LoginRequest,
    LoteCreate,
    LoteOut,
    TemperaturaCreate,
    TokenResponse,
)
from security import (
    create_access_token,
    get_current_user,
    hash_password,
    require_roles,
    verify_password,
)

load_dotenv()

ENV = os.getenv("ENVIRONMENT", "development").lower()
IS_PROD = ENV == "production"

limiter = Limiter(key_func=get_remote_address)

app = FastAPI(
    title="BioTrack V — API Clínica",
    description=(
        "Sistema de gestión de stock, despacho FEFO y monitoreo de cadena de frío "
        "para CESFAM y Postas Rurales de la Provincia de San Antonio (ISO/IEC 27001 · OWASP)."
    ),
    version="1.0.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None if IS_PROD else "/openapi.json",
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

if not IS_PROD and os.path.isdir("static"):
    app.mount("/static", StaticFiles(directory="static"), name="static")

allowed_origins = [
    origin.strip()
    for origin in os.getenv(
        "ALLOWED_ORIGINS",
        "http://localhost:5173,https://biotrack-v-frontend.vercel.app",
    ).split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

DOCS_PATHS = {"/docs", "/openapi.json"}


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"

    if not IS_PROD and request.url.path in DOCS_PATHS:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'"
        )
    else:
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"

    return response


if not IS_PROD:

    @app.get("/docs", include_in_schema=False)
    def custom_swagger_ui():
        swagger = get_swagger_ui_html(
            openapi_url="/openapi.json",
            title="BioTrack V — Documentación Interactiva API",
            swagger_js_url="/static/swagger-ui-bundle.js",
            swagger_css_url="/static/swagger-ui.css",
            swagger_ui_parameters={
                "docExpansion": "list",
                "defaultModelsExpandDepth": -1,
                "displayRequestDuration": True,
                "filter": True,
                "persistAuthorization": True,
            },
        )
        custom_style = """
        <style>
          body { background: #0b1220 !important; color: #e2e8f0; }
          .swagger-ui .topbar { background: #0f172a; border-bottom: 1px solid #1e293b; }
          .swagger-ui .topbar-wrapper .link span { display: none; }
          .swagger-ui .topbar-wrapper .link::after {
            content: "BioTrack V · API Clínica (CESFAM San Antonio)";
            color: #5eead4; font-weight: 700; font-size: 16px;
          }
          .swagger-ui .info .title { color: #f8fafc; }
          .swagger-ui .info p, .swagger-ui .opblock-tag { color: #cbd5e1; }
          .swagger-ui .scheme-container { background: #111c33; box-shadow: none; }
        </style>
        """
        html = swagger.body.decode("utf-8").replace("</head>", f"{custom_style}</head>")
        return HTMLResponse(content=html)


def registrar_auditoria(
    db: Session,
    id_usuario: Optional[int],
    accion: str,
    entidad: str,
    id_registro: Optional[int],
    detalle: str,
    request: Request,
):
    ip = request.client.host if request.client else "desconocida"
    log = AuditoriaLog(
        id_usuario=id_usuario,
        accion=accion,
        entidad_afectada=entidad,
        id_registro_afectado=id_registro,
        detalle=detalle,
        ip_origen=ip,
        fecha_evento=datetime.now(timezone.utc),
    )
    db.add(log)


def seed_initial_data():
    db = SessionLocal()
    try:
        if db.query(Rol).count() == 0:
            roles = [
                Rol(
                    id_rol=1,
                    nombre_rol="ADMIN_QF",
                    descripcion="Químico Farmacéutico: control total, liberación de cuarentena y mermas.",
                ),
                Rol(
                    id_rol=2,
                    nombre_rol="OPERADOR_TENS",
                    descripcion="Operador clínico (TENS/Enfermería): recepción, temperatura y despacho FEFO.",
                ),
                Rol(
                    id_rol=3,
                    nombre_rol="AUDITOR",
                    descripcion="Auditoría / Dirección CESFAM: consulta de solo lectura sobre indicadores y bitácora.",
                ),
            ]
            db.add_all(roles)
            db.commit()

        if db.query(Usuario).count() == 0:
            usuarios = [
                Usuario(
                    nombre_completo="Dra. Camila Valdés",
                    email="qf.valdes@cesfamsanantonio.cl",
                    password_hash=hash_password("Admin123!"),
                    id_rol=1,
                    activo=True,
                ),
                Usuario(
                    nombre_completo="Carlos Muñoz (TENS)",
                    email="c.munoz@cesfamsanantonio.cl",
                    password_hash=hash_password("Operador123!"),
                    id_rol=2,
                    activo=True,
                ),
                Usuario(
                    nombre_completo="Dirección Salud Municipal",
                    email="auditoria@cesfamsanantonio.cl",
                    password_hash=hash_password("Auditor123!"),
                    id_rol=3,
                    activo=True,
                ),
            ]
            db.add_all(usuarios)
            db.commit()

        if db.query(EquipoRefrigeracion).count() == 0:
            equipos = [
                EquipoRefrigeracion(
                    codigo_equipo="PNI-01",
                    nombre_equipo="Refrigerador PNI Vacunatorio 1",
                    ubicacion="Vacunatorio Principal",
                    temp_min=2.0,
                    temp_max=8.0,
                    estado_operativo="NORMAL",
                ),
                EquipoRefrigeracion(
                    codigo_equipo="FAR-02",
                    nombre_equipo="Refrigerador Farmacia Central",
                    ubicacion="Bodega Farmacia",
                    temp_min=2.0,
                    temp_max=8.0,
                    estado_operativo="NORMAL",
                ),
            ]
            db.add_all(equipos)
            db.commit()

        if db.query(Insumo).count() == 0:
            insumos = [
                Insumo(
                    codigo_insumo="VAC-HEX-01",
                    nombre_insumo="Vacuna Hexavalente PNI",
                    categoria="Vacuna PNI",
                    requiere_cadena_frio=True,
                    stock_minimo=20,
                ),
                Insumo(
                    codigo_insumo="INS-NPH-02",
                    nombre_insumo="Insulina Humana NPH 100 UI/mL",
                    categoria="Termolábil Crítico",
                    requiere_cadena_frio=True,
                    stock_minimo=15,
                ),
                Insumo(
                    codigo_insumo="PSI-DIA-03",
                    nombre_insumo="Diazepam 10 mg/2 mL Ampolla",
                    categoria="Psicotrópico Controlado",
                    requiere_cadena_frio=False,
                    stock_minimo=10,
                ),
            ]
            db.add_all(insumos)
            db.commit()

        if db.query(Lote).count() == 0:
            eq1 = db.query(EquipoRefrigeracion).filter_by(codigo_equipo="PNI-01").first()
            eq2 = db.query(EquipoRefrigeracion).filter_by(codigo_equipo="FAR-02").first()
            vac = db.query(Insumo).filter_by(codigo_insumo="VAC-HEX-01").first()
            ins = db.query(Insumo).filter_by(codigo_insumo="INS-NPH-02").first()

            if eq1 and eq2 and vac and ins:
                lotes = [
                    Lote(
                        id_insumo=vac.id_insumo,
                        id_equipo=eq1.id_equipo,
                        codigo_lote="LOTE-HEX-2026A",
                        fecha_vencimiento=date(2026, 12, 15),
                        cantidad_inicial=40,
                        cantidad_actual=40,
                        estado="DISPONIBLE",
                    ),
                    Lote(
                        id_insumo=vac.id_insumo,
                        id_equipo=eq1.id_equipo,
                        codigo_lote="LOTE-HEX-2027B",
                        fecha_vencimiento=date(2027, 4, 30),
                        cantidad_inicial=60,
                        cantidad_actual=60,
                        estado="DISPONIBLE",
                    ),
                    Lote(
                        id_insumo=ins.id_insumo,
                        id_equipo=eq2.id_equipo,
                        codigo_lote="LOTE-INS-2026C",
                        fecha_vencimiento=date(2026, 12, 20),
                        cantidad_inicial=25,
                        cantidad_actual=25,
                        estado="DISPONIBLE",
                    ),
                ]
                db.add_all(lotes)
                db.commit()
    finally:
        db.close()


@app.on_event("startup")
def on_startup():
    Base.metadata.create_all(bind=engine)
    seed_initial_data()


# 0. Estado del Sistema
@app.get("/", tags=["0. Estado del Sistema"], summary="Verificar estado del servicio")
def health_check():
    return {
        "status": "online",
        "sistema": "BioTrack V API",
        "entorno": ENV,
        "normativa": "ISO 9001 / ISO 27001 / OWASP",
    }


# RF01: Autenticación y emisión de JWT (CP-06 Rate Limit 5/min)
@app.post(
    "/api/auth/login",
    response_model=TokenResponse,
    tags=["1. Autenticación y RBAC"],
    summary="Iniciar sesión y obtener token JWT",
)
@limiter.limit("5/minute")
def login(data: LoginRequest, request: Request, db: Session = Depends(get_db)):
    usuario = db.query(Usuario).filter(Usuario.email == data.email.lower().strip()).first()

    if not usuario or not usuario.activo or not verify_password(data.password, usuario.password_hash):
        registrar_auditoria(
            db,
            usuario.id_usuario if usuario else None,
            "LOGIN_FALLIDO",
            "usuarios",
            usuario.id_usuario if usuario else None,
            f"Intento fallido de inicio de sesión para correo: {data.email}",
            request,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales incorrectas",
        )

    token = create_access_token({"sub": str(usuario.id_usuario), "rol": usuario.id_rol})
    registrar_auditoria(
        db,
        usuario.id_usuario,
        "LOGIN_EXITOSO",
        "usuarios",
        usuario.id_usuario,
        f"Inicio de sesión exitoso ({usuario.email})",
        request,
    )
    db.commit()

    return {
        "access_token": token,
        "token_type": "bearer",
        "usuario": {
            "id": usuario.id_usuario,
            "nombre": usuario.nombre_completo,
            "email": usuario.email,
            "id_rol": usuario.id_rol,
        },
    }


# RF02: Gestión de Insumos y Lotes
@app.get(
    "/api/insumos",
    response_model=List[InsumoOut],
    tags=["2. Catálogo e Inventario"],
    summary="Listar insumos críticos (búsqueda segura parametrizada)",
)
def listar_insumos(
    q: Optional[str] = Query(default=None, max_length=100),
    limit: int = Query(default=50, ge=1, le=200),
    current=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(Insumo)
    if q and q.strip():
        patron = f"%{q.strip()}%"
        query = query.filter(
            (Insumo.nombre_insumo.ilike(patron)) | (Insumo.codigo_insumo.ilike(patron))
        )
    return query.order_by(Insumo.id_insumo.asc()).limit(limit).all()


@app.post(
    "/api/insumos",
    response_model=InsumoOut,
    status_code=status.HTTP_201_CREATED,
    tags=["2. Catálogo e Inventario"],
    summary="Registrar nuevo insumo clínico",
)
def crear_insumo(
    data: InsumoCreate,
    request: Request,
    current=Depends(require_roles(["ADMIN_QF"])),
    db: Session = Depends(get_db),
):
    existe = db.query(Insumo).filter(Insumo.codigo_insumo == data.codigo_insumo.strip()).first()
    if existe:
        raise HTTPException(status_code=400, detail="El código de insumo ya existe.")

    nuevo = Insumo(
        codigo_insumo=data.codigo_insumo.strip(),
        nombre_insumo=data.nombre_insumo.strip(),
        categoria=data.categoria.strip(),
        requiere_cadena_frio=data.requiere_cadena_frio,
        stock_minimo=data.stock_minimo,
    )
    db.add(nuevo)
    db.flush()
    registrar_auditoria(
        db,
        current["usuario"].id_usuario,
        "CREAR_INSUMO",
        "insumos",
        nuevo.id_insumo,
        f"Insumo creado: {nuevo.codigo_insumo} - {nuevo.nombre_insumo}",
        request,
    )
    db.commit()
    db.refresh(nuevo)
    return nuevo


@app.get(
    "/api/lotes",
    response_model=List[LoteOut],
    tags=["2. Catálogo e Inventario"],
    summary="Listar lotes ordenados por vencimiento (FEFO)",
)
def listar_lotes(
    limit: int = Query(default=100, ge=1, le=300),
    current=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return db.query(Lote).order_by(Lote.fecha_vencimiento.asc()).limit(limit).all()


@app.post(
    "/api/lotes",
    response_model=LoteOut,
    status_code=status.HTTP_201_CREATED,
    tags=["2. Catálogo e Inventario"],
    summary="Ingresar nuevo lote al inventario",
)
def crear_lote(
    data: LoteCreate,
    request: Request,
    current=Depends(require_roles(["ADMIN_QF", "OPERADOR_TENS"])),
    db: Session = Depends(get_db),
):
    insumo = db.query(Insumo).filter(Insumo.id_insumo == data.id_insumo).first()
    if not insumo:
        raise HTTPException(status_code=404, detail="Insumo no encontrado.")

    if data.id_equipo is not None:
        equipo = (
            db.query(EquipoRefrigeracion)
            .filter(EquipoRefrigeracion.id_equipo == data.id_equipo)
            .first()
        )
        if not equipo:
            raise HTTPException(status_code=404, detail="Equipo de refrigeración no encontrado.")

    nuevo_lote = Lote(
        id_insumo=data.id_insumo,
        id_equipo=data.id_equipo,
        codigo_lote=data.codigo_lote.strip(),
        fecha_vencimiento=data.fecha_vencimiento,
        cantidad_inicial=data.cantidad_inicial,
        cantidad_actual=data.cantidad_inicial,
        estado="DISPONIBLE",
    )
    db.add(nuevo_lote)
    db.flush()

    mov = MovimientoInventario(
        id_lote=nuevo_lote.id_lote,
        id_usuario=current["usuario"].id_usuario,
        tipo_movimiento="INGRESO",
        cantidad=data.cantidad_inicial,
        observacion="Recepción inicial de lote",
    )
    db.add(mov)

    registrar_auditoria(
        db,
        current["usuario"].id_usuario,
        "INGRESO_LOTE",
        "lotes",
        nuevo_lote.id_lote,
        f"Ingreso lote {nuevo_lote.codigo_lote} ({data.cantidad_inicial} unid., vence {data.fecha_vencimiento})",
        request,
    )
    db.commit()
    db.refresh(nuevo_lote)
    return nuevo_lote


# RF05: Despacho automático bajo regla FEFO (CP-03) con bloqueo de fila FOR UPDATE
@app.post(
    "/api/lotes/despacho",
    tags=["3. Inventario y Despacho FEFO"],
    summary="Despachar insumo bajo regla FEFO",
)
def despachar_fefo(
    data: DespachoFEFORequest,
    request: Request,
    current=Depends(require_roles(["ADMIN_QF", "OPERADOR_TENS"])),
    db: Session = Depends(get_db),
):
    lote = (
        db.query(Lote)
        .filter(
            Lote.id_insumo == data.id_insumo,
            Lote.estado == "DISPONIBLE",
            Lote.cantidad_actual >= data.cantidad,
            Lote.fecha_vencimiento >= date.today(),
        )
        .order_by(Lote.fecha_vencimiento.asc())
        .with_for_update()
        .first()
    )

    if not lote:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="No hay lotes disponibles vigentes (pueden estar agotados, vencidos o en CUARENTENA).",
        )

    lote.cantidad_actual -= data.cantidad
    if lote.cantidad_actual == 0:
        lote.estado = "AGOTADO"

    mov = MovimientoInventario(
        id_lote=lote.id_lote,
        id_usuario=current["usuario"].id_usuario,
        tipo_movimiento="DESPACHO_FEFO",
        cantidad=data.cantidad,
        observacion=data.observacion,
    )
    db.add(mov)

    registrar_auditoria(
        db,
        current["usuario"].id_usuario,
        "DESPACHO_FEFO",
        "lotes",
        lote.id_lote,
        f"Despacho FEFO de {data.cantidad} unid. del lote {lote.codigo_lote} (vence {lote.fecha_vencimiento})",
        request,
    )
    db.commit()

    return {
        "mensaje": "Despacho realizado exitosamente bajo regla FEFO",
        "lote_seleccionado": lote.codigo_lote,
        "fecha_vencimiento": str(lote.fecha_vencimiento),
        "stock_restante": lote.cantidad_actual,
    }


# RF03 y RF04: Cadena de Frío y Cuarentena Preventiva (CP-02)
@app.get(
    "/api/equipos",
    response_model=List[EquipoOut],
    tags=["4. Cadena de Frío y Cuarentena"],
    summary="Listar equipos de refrigeración",
)
def listar_equipos(
    current=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return db.query(EquipoRefrigeracion).order_by(EquipoRefrigeracion.id_equipo.asc()).all()


@app.post(
    "/api/equipos",
    response_model=EquipoOut,
    status_code=status.HTTP_201_CREATED,
    tags=["4. Cadena de Frío y Cuarentena"],
    summary="Registrar equipo refrigerante",
)
def crear_equipo(
    data: EquipoCreate,
    request: Request,
    current=Depends(require_roles(["ADMIN_QF"])),
    db: Session = Depends(get_db),
):
    equipo = EquipoRefrigeracion(
        codigo_equipo=data.codigo_equipo.strip(),
        nombre_equipo=data.nombre_equipo.strip(),
        ubicacion=data.ubicacion.strip(),
        temp_min=data.temp_min,
        temp_max=data.temp_max,
        estado_operativo="NORMAL",
    )
    db.add(equipo)
    db.flush()
    registrar_auditoria(
        db,
        current["usuario"].id_usuario,
        "CREAR_EQUIPO",
        "equipos_refrigeracion",
        equipo.id_equipo,
        f"Equipo creado: {equipo.codigo_equipo} ({equipo.ubicacion})",
        request,
    )
    db.commit()
    db.refresh(equipo)
    return equipo


@app.post(
    "/api/temperaturas",
    status_code=status.HTTP_201_CREATED,
    tags=["4. Cadena de Frío y Cuarentena"],
    summary="Registrar lectura de temperatura y evaluar excursión térmica",
)
def registrar_temperatura(
    data: TemperaturaCreate,
    request: Request,
    current=Depends(require_roles(["ADMIN_QF", "OPERADOR_TENS"])),
    db: Session = Depends(get_db),
):
    equipo = (
        db.query(EquipoRefrigeracion)
        .filter(EquipoRefrigeracion.id_equipo == data.id_equipo)
        .first()
    )
    if not equipo:
        raise HTTPException(status_code=404, detail="Equipo de refrigeración no encontrado.")

    es_excursion = data.temperatura_c < float(equipo.temp_min) or data.temperatura_c > float(
        equipo.temp_max
    )

    lectura = RegistroTemperatura(
        id_equipo=equipo.id_equipo,
        id_usuario=current["usuario"].id_usuario,
        temperatura_c=data.temperatura_c,
        es_excursion=es_excursion,
        observacion=data.observacion,
    )
    db.add(lectura)

    lotes_afectados = 0
    if es_excursion:
        equipo.estado_operativo = "ALERTA_CRITICA"
        lotes_disponibles = (
            db.query(Lote)
            .filter(Lote.id_equipo == equipo.id_equipo, Lote.estado == "DISPONIBLE")
            .all()
        )
        for lote in lotes_disponibles:
            lote.estado = "CUARENTENA"
            lotes_afectados += 1

        mensaje = (
            f"EXCURSIÓN TÉRMICA ({data.temperatura_c}°C) en {equipo.codigo_equipo}. "
            f"{lotes_afectados} lotes bloqueados en CUARENTENA."
        )
    else:
        equipo.estado_operativo = "NORMAL"
        mensaje = f"Lectura normal ({data.temperatura_c}°C) registrada en {equipo.codigo_equipo}."

    registrar_auditoria(
        db,
        current["usuario"].id_usuario,
        "LECTURA_TEMPERATURA",
        "equipos_refrigeracion",
        equipo.id_equipo,
        mensaje,
        request,
    )
    db.commit()

    return {
        "mensaje": mensaje,
        "es_excursion": es_excursion,
        "lotes_en_cuarentena": lotes_afectados,
    }


# RF06: Gestión de Cuarentena y Mermas (Solo ADMIN_QF - CP-01)
@app.post(
    "/api/lotes/liberar",
    tags=["4. Cadena de Frío y Cuarentena"],
    summary="Liberar lote de cuarentena o declarar merma (Solo Químico Farmacéutico)",
)
def gestionar_cuarentena(
    data: LiberarCuarentenaRequest,
    request: Request,
    current=Depends(require_roles(["ADMIN_QF"])),
    db: Session = Depends(get_db),
):
    lote = db.query(Lote).filter(Lote.id_lote == data.id_lote).first()
    if not lote:
        raise HTTPException(status_code=404, detail="Lote no encontrado.")
    if lote.estado != "CUARENTENA":
        raise HTTPException(status_code=400, detail="El lote no se encuentra en CUARENTENA.")

    accion_upper = data.accion.strip().upper()
    if accion_upper == "LIBERAR":
        lote.estado = "DISPONIBLE"
        if lote.id_equipo:
            equipo = (
                db.query(EquipoRefrigeracion)
                .filter(EquipoRefrigeracion.id_equipo == lote.id_equipo)
                .first()
            )
            if equipo:
                equipo.estado_operativo = "NORMAL"
        detalle = f"Lote {lote.codigo_lote} LIBERADO de cuarentena. Motivo: {data.observacion}"
    elif accion_upper == "MERMA":
        lote.estado = "MERMA"
        detalle = f"Lote {lote.codigo_lote} dado de baja por MERMA. Motivo: {data.observacion}"
    else:
        raise HTTPException(status_code=400, detail="Acción inválida. Use LIBERAR o MERMA.")

    registrar_auditoria(
        db,
        current["usuario"].id_usuario,
        f"CUARENTENA_{accion_upper}",
        "lotes",
        lote.id_lote,
        detalle,
        request,
    )
    db.commit()

    return {"mensaje": detalle, "estado_actual": lote.estado}


# RF07: Bitácora de Auditoría
@app.get(
    "/api/auditoria",
    response_model=List[AuditoriaOut],
    tags=["5. Auditoría y Trazabilidad"],
    summary="Consultar bitácora inmutable de auditoría",
)
def listar_auditoria(
    limit: int = Query(default=100, ge=1, le=500),
    current=Depends(require_roles(["ADMIN_QF", "AUDITOR", "OPERADOR_TENS"])),
    db: Session = Depends(get_db),
):
    return db.query(AuditoriaLog).order_by(AuditoriaLog.id_log.desc()).limit(limit).all()