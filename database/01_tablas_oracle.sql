
-- ---------------------------------------------------------------------
-- 2. TABLAS DE SEGURIDAD: ROLES Y USUARIOS (RF01, RF02)
-- ---------------------------------------------------------------------
CREATE TABLE roles (
    id_rol        NUMBER GENERATED ALWAYS AS IDENTITY,
    nombre        VARCHAR2(30)  NOT NULL,
    descripcion   VARCHAR2(150),
    CONSTRAINT pk_roles        PRIMARY KEY (id_rol),
    CONSTRAINT uq_roles_nombre UNIQUE (nombre)
);

CREATE TABLE usuarios (
    id_usuario      NUMBER GENERATED ALWAYS AS IDENTITY,
    nombre          VARCHAR2(100) NOT NULL,
    usuario         VARCHAR2(50)  NOT NULL,
    contrasena      VARCHAR2(255) NOT NULL,  -- hash, nunca texto plano
    id_rol          NUMBER        NOT NULL,
    estado          VARCHAR2(10)  DEFAULT 'ACTIVO' NOT NULL,
    fecha_creacion  TIMESTAMP     DEFAULT SYSTIMESTAMP NOT NULL,
    ultimo_acceso   TIMESTAMP,
    CONSTRAINT pk_usuarios         PRIMARY KEY (id_usuario),
    CONSTRAINT uq_usuarios_usuario UNIQUE (usuario),
    CONSTRAINT fk_usuarios_rol     FOREIGN KEY (id_rol) REFERENCES roles (id_rol),
    CONSTRAINT ck_usuarios_estado  CHECK (estado IN ('ACTIVO', 'INACTIVO'))
);

-- ---------------------------------------------------------------------
-- 3. CLIENTES (RF03)
-- ---------------------------------------------------------------------
CREATE TABLE clientes (
    id_cliente      NUMBER GENERATED ALWAYS AS IDENTITY,
    nombre          VARCHAR2(120) NOT NULL,
    documento       VARCHAR2(20)  NOT NULL,
    telefono        VARCHAR2(20),
    email           VARCHAR2(120),
    direccion       VARCHAR2(200),
    fecha_registro  TIMESTAMP     DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT pk_clientes           PRIMARY KEY (id_cliente),
    CONSTRAINT uq_clientes_documento UNIQUE (documento),
    CONSTRAINT ck_clientes_email     CHECK (email IS NULL OR REGEXP_LIKE(email,
        '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'))
);

-- ---------------------------------------------------------------------
-- 4. CATEGORIAS Y PRODUCTOS (RF04)
-- ---------------------------------------------------------------------
CREATE TABLE categorias (
    id_categoria  NUMBER GENERATED ALWAYS AS IDENTITY,
    nombre        VARCHAR2(60) NOT NULL,
    CONSTRAINT pk_categorias        PRIMARY KEY (id_categoria),
    CONSTRAINT uq_categorias_nombre UNIQUE (nombre)
);

CREATE TABLE productos (
    id_producto      NUMBER GENERATED ALWAYS AS IDENTITY,
    codigo_producto  VARCHAR2(30)   NOT NULL,
    nombre           VARCHAR2(120)  NOT NULL,
    descripcion      VARCHAR2(300),
    precio_compra    NUMBER(12,2)   NOT NULL,
    precio_venta     NUMBER(12,2)   NOT NULL,
    stock            NUMBER(10)     DEFAULT 0 NOT NULL,
    stock_minimo     NUMBER(10)     DEFAULT 0 NOT NULL,
    id_categoria     NUMBER         NOT NULL,
    estado           VARCHAR2(10)   DEFAULT 'ACTIVO' NOT NULL,  -- borrado logico
    CONSTRAINT pk_productos          PRIMARY KEY (id_producto),
    CONSTRAINT uq_productos_codigo   UNIQUE (codigo_producto),
    CONSTRAINT fk_productos_categ    FOREIGN KEY (id_categoria)
                                     REFERENCES categorias (id_categoria),
    CONSTRAINT ck_productos_precios  CHECK (precio_compra >= 0
                                            AND precio_venta > precio_compra),
    CONSTRAINT ck_productos_stock    CHECK (stock >= 0),
    CONSTRAINT ck_productos_stockmin CHECK (stock_minimo >= 0),
    CONSTRAINT ck_productos_estado   CHECK (estado IN ('ACTIVO', 'INACTIVO'))
);

-- ---------------------------------------------------------------------
-- 5. CAJAS: APERTURA Y CIERRE (RF11, RF12)
-- ---------------------------------------------------------------------
CREATE TABLE cajas (
    id_caja          NUMBER GENERATED ALWAYS AS IDENTITY,
    id_usuario       NUMBER        NOT NULL,   -- cajero que abre la caja
    fecha_apertura   TIMESTAMP     DEFAULT SYSTIMESTAMP NOT NULL,
    monto_inicial    NUMBER(12,2)  NOT NULL,
    fecha_cierre     TIMESTAMP,
    total_ventas     NUMBER(12,2),
    ventas_efectivo  NUMBER(12,2),
    ventas_tarjeta   NUMBER(12,2),
    total_esperado   NUMBER(12,2),             -- monto_inicial + ventas_efectivo
    monto_contado    NUMBER(12,2),             -- efectivo contado al cerrar
    diferencia       NUMBER(12,2),             -- monto_contado - total_esperado
    estado           VARCHAR2(10)  DEFAULT 'ABIERTA' NOT NULL,
    CONSTRAINT pk_cajas          PRIMARY KEY (id_caja),
    CONSTRAINT fk_cajas_usuario  FOREIGN KEY (id_usuario) REFERENCES usuarios (id_usuario),
    CONSTRAINT ck_cajas_inicial  CHECK (monto_inicial >= 0),
    CONSTRAINT ck_cajas_estado   CHECK (estado IN ('ABIERTA', 'CERRADA')),
    CONSTRAINT ck_cajas_cierre   CHECK (
        (estado = 'ABIERTA' AND fecha_cierre IS NULL) OR
        (estado = 'CERRADA' AND fecha_cierre IS NOT NULL))
);

-- Un cajero solo puede tener UNA caja abierta a la vez
CREATE UNIQUE INDEX ux_cajas_abierta
    ON cajas (CASE WHEN estado = 'ABIERTA' THEN id_usuario END);

-- ---------------------------------------------------------------------
-- 6. VENTAS, DETALLE Y PAGOS (RF07, RF08, RF10)
-- ---------------------------------------------------------------------
CREATE TABLE ventas (
    id_venta      NUMBER GENERATED ALWAYS AS IDENTITY,
    fecha         TIMESTAMP     DEFAULT SYSTIMESTAMP NOT NULL,
    id_cliente    NUMBER        NOT NULL,   -- por defecto "Consumidor Final"
    id_usuario    NUMBER        NOT NULL,   -- cajero que registra la venta
    id_caja       NUMBER        NOT NULL,
    subtotal      NUMBER(12,2)  NOT NULL,
    impuestos     NUMBER(12,2)  DEFAULT 0 NOT NULL,
    total         NUMBER(12,2)  NOT NULL,
    metodo_pago   VARCHAR2(15)  NOT NULL,
    estado        VARCHAR2(10)  DEFAULT 'COMPLETADA' NOT NULL,
    CONSTRAINT pk_ventas         PRIMARY KEY (id_venta),
    CONSTRAINT fk_ventas_cliente FOREIGN KEY (id_cliente) REFERENCES clientes (id_cliente),
    CONSTRAINT fk_ventas_usuario FOREIGN KEY (id_usuario) REFERENCES usuarios (id_usuario),
    CONSTRAINT fk_ventas_caja    FOREIGN KEY (id_caja)    REFERENCES cajas (id_caja),
    CONSTRAINT ck_ventas_montos  CHECK (subtotal >= 0 AND impuestos >= 0
                                        AND total = subtotal + impuestos),
    CONSTRAINT ck_ventas_metodo  CHECK (metodo_pago IN
                                 ('EFECTIVO', 'TARJETA', 'TRANSFERENCIA', 'MIXTO')),
    CONSTRAINT ck_ventas_estado  CHECK (estado IN ('COMPLETADA', 'ANULADA'))
);

CREATE TABLE detalle_venta (
    id_detalle       NUMBER GENERATED ALWAYS AS IDENTITY,
    id_venta         NUMBER        NOT NULL,
    id_producto      NUMBER        NOT NULL,
    cantidad         NUMBER(10)    NOT NULL,
    precio_unitario  NUMBER(12,2)  NOT NULL,
    subtotal         NUMBER(12,2)  NOT NULL,
    CONSTRAINT pk_detalle_venta    PRIMARY KEY (id_detalle),
    CONSTRAINT fk_detalle_venta    FOREIGN KEY (id_venta)    REFERENCES ventas (id_venta),
    CONSTRAINT fk_detalle_producto FOREIGN KEY (id_producto) REFERENCES productos (id_producto),
    CONSTRAINT uq_detalle_prod     UNIQUE (id_venta, id_producto),
    CONSTRAINT ck_detalle_cant     CHECK (cantidad > 0),
    CONSTRAINT ck_detalle_precio   CHECK (precio_unitario >= 0),
    CONSTRAINT ck_detalle_subtotal CHECK (subtotal = cantidad * precio_unitario)
);

-- Soporta el pago mixto: una venta puede tener varios pagos
CREATE TABLE pagos_venta (
    id_pago    NUMBER GENERATED ALWAYS AS IDENTITY,
    id_venta   NUMBER        NOT NULL,
    metodo     VARCHAR2(15)  NOT NULL,
    monto      NUMBER(12,2)  NOT NULL,
    CONSTRAINT pk_pagos_venta    PRIMARY KEY (id_pago),
    CONSTRAINT fk_pagos_venta    FOREIGN KEY (id_venta) REFERENCES ventas (id_venta),
    CONSTRAINT ck_pagos_metodo   CHECK (metodo IN ('EFECTIVO', 'TARJETA', 'TRANSFERENCIA')),
    CONSTRAINT ck_pagos_monto    CHECK (monto > 0)
);

-- ---------------------------------------------------------------------
-- 7. MOVIMIENTOS DE INVENTARIO (RF05, RF06)
-- ---------------------------------------------------------------------
CREATE TABLE movimientos_inventario (
    id_movimiento    NUMBER GENERATED ALWAYS AS IDENTITY,
    id_producto      NUMBER        NOT NULL,
    tipo             VARCHAR2(10)  NOT NULL,
    motivo           VARCHAR2(15)  NOT NULL,
    cantidad         NUMBER(10)    NOT NULL,
    stock_anterior   NUMBER(10)    NOT NULL,
    stock_resultante NUMBER(10)    NOT NULL,
    fecha            TIMESTAMP     DEFAULT SYSTIMESTAMP NOT NULL,
    id_usuario       NUMBER        NOT NULL,
    id_venta         NUMBER,                    -- solo cuando el motivo es VENTA
    observacion      VARCHAR2(200),
    CONSTRAINT pk_movimientos       PRIMARY KEY (id_movimiento),
    CONSTRAINT fk_mov_producto      FOREIGN KEY (id_producto) REFERENCES productos (id_producto),
    CONSTRAINT fk_mov_usuario       FOREIGN KEY (id_usuario)  REFERENCES usuarios (id_usuario),
    CONSTRAINT fk_mov_venta         FOREIGN KEY (id_venta)    REFERENCES ventas (id_venta),
    CONSTRAINT ck_mov_cantidad      CHECK (cantidad > 0),
    CONSTRAINT ck_mov_stock         CHECK (stock_anterior >= 0 AND stock_resultante >= 0),
    CONSTRAINT ck_mov_tipo          CHECK (tipo IN ('ENTRADA', 'SALIDA', 'AJUSTE')),
    CONSTRAINT ck_mov_tipo_motivo   CHECK (
        (tipo = 'ENTRADA' AND motivo IN ('COMPRA', 'DEVOLUCION', 'AJUSTE')) OR
        (tipo = 'SALIDA'  AND motivo IN ('VENTA', 'PERDIDA', 'AJUSTE'))     OR
        (tipo = 'AJUSTE'  AND motivo = 'AJUSTE')),
    CONSTRAINT ck_mov_venta_motivo  CHECK (id_venta IS NULL OR motivo = 'VENTA')
);

-- ---------------------------------------------------------------------
-- 8. FACTURAS (RF09)
-- ---------------------------------------------------------------------
CREATE SEQUENCE seq_numero_factura START WITH 1 INCREMENT BY 1 NOCACHE;

CREATE TABLE facturas (
    id_factura         NUMBER GENERATED ALWAYS AS IDENTITY,
    numero_factura     VARCHAR2(20)  NOT NULL,  -- ejemplo: FAC-000001
    id_venta           NUMBER        NOT NULL,  -- una venta genera una factura
    fecha_emision      TIMESTAMP     DEFAULT SYSTIMESTAMP NOT NULL,
    subtotal           NUMBER(12,2)  NOT NULL,
    impuestos          NUMBER(12,2)  DEFAULT 0 NOT NULL,
    total              NUMBER(12,2)  NOT NULL,
    estado             VARCHAR2(10)  DEFAULT 'EMITIDA' NOT NULL,
    fecha_anulacion    TIMESTAMP,
    id_usuario_anula   NUMBER,
    motivo_anulacion   VARCHAR2(200),
    CONSTRAINT pk_facturas        PRIMARY KEY (id_factura),
    CONSTRAINT uq_facturas_numero UNIQUE (numero_factura),
    CONSTRAINT uq_facturas_venta  UNIQUE (id_venta),
    CONSTRAINT fk_facturas_venta  FOREIGN KEY (id_venta) REFERENCES ventas (id_venta),
    CONSTRAINT fk_facturas_anula  FOREIGN KEY (id_usuario_anula) REFERENCES usuarios (id_usuario),
    CONSTRAINT ck_facturas_montos CHECK (subtotal >= 0 AND impuestos >= 0
                                         AND total = subtotal + impuestos),
    CONSTRAINT ck_facturas_estado CHECK (estado IN ('EMITIDA', 'ANULADA')),
    CONSTRAINT ck_facturas_anul   CHECK (
        (estado = 'EMITIDA' AND fecha_anulacion IS NULL AND id_usuario_anula IS NULL) OR
        (estado = 'ANULADA' AND fecha_anulacion IS NOT NULL AND id_usuario_anula IS NOT NULL))
);

-- ---------------------------------------------------------------------
-- 9. AUDITORIA (RF16)
-- ---------------------------------------------------------------------
CREATE TABLE auditoria (
    id_auditoria    NUMBER GENERATED ALWAYS AS IDENTITY,
    id_usuario      NUMBER,                     -- puede ser nulo si el login falla
    evento          VARCHAR2(30)   NOT NULL,
    tabla_afectada  VARCHAR2(40),
    id_registro     NUMBER,
    descripcion     VARCHAR2(400),
    fecha           TIMESTAMP      DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT pk_auditoria        PRIMARY KEY (id_auditoria),
    CONSTRAINT fk_auditoria_usuario FOREIGN KEY (id_usuario) REFERENCES usuarios (id_usuario),
    CONSTRAINT ck_auditoria_evento CHECK (evento IN (
        'INICIO_SESION', 'VENTA', 'ANULACION', 'CAMBIO_INVENTARIO',
        'CAMBIO_PRODUCTO', 'CAMBIO_USUARIO', 'APERTURA_CAJA', 'CIERRE_CAJA'))
);

-- ---------------------------------------------------------------------
-- 10. INDICES PARA CONSULTAS FRECUENTES (rendimiento, RNF03)
-- ---------------------------------------------------------------------
CREATE INDEX ix_usuarios_rol       ON usuarios (id_rol);
CREATE INDEX ix_clientes_nombre    ON clientes (nombre);
CREATE INDEX ix_productos_nombre   ON productos (nombre);
CREATE INDEX ix_productos_categ    ON productos (id_categoria);
CREATE INDEX ix_cajas_usuario      ON cajas (id_usuario, fecha_apertura);
CREATE INDEX ix_ventas_fecha       ON ventas (fecha);
CREATE INDEX ix_ventas_cliente     ON ventas (id_cliente);
CREATE INDEX ix_ventas_usuario     ON ventas (id_usuario);
CREATE INDEX ix_ventas_caja        ON ventas (id_caja);
CREATE INDEX ix_detalle_producto   ON detalle_venta (id_producto);
CREATE INDEX ix_pagos_venta        ON pagos_venta (id_venta);
CREATE INDEX ix_mov_producto       ON movimientos_inventario (id_producto, fecha);
CREATE INDEX ix_mov_usuario        ON movimientos_inventario (id_usuario);
CREATE INDEX ix_mov_venta          ON movimientos_inventario (id_venta);
CREATE INDEX ix_facturas_fecha     ON facturas (fecha_emision);
CREATE INDEX ix_auditoria_fecha    ON auditoria (fecha);
CREATE INDEX ix_auditoria_usuario  ON auditoria (id_usuario);

-- ---------------------------------------------------------------------
-- 11. DATOS INICIALES
-- ---------------------------------------------------------------------
INSERT INTO roles (nombre, descripcion)
    VALUES ('ADMINISTRADOR', 'Acceso total al sistema');
INSERT INTO roles (nombre, descripcion)
    VALUES ('CAJERO', 'Registra ventas y administra su caja');
INSERT INTO roles (nombre, descripcion)
    VALUES ('SUPERVISOR', 'Consulta reportes, ventas e inventario');

INSERT INTO categorias (nombre) VALUES ('General');

-- Cliente obligatorio del RF03
INSERT INTO clientes (nombre, documento) VALUES ('Consumidor Final', '0000000000');

-- Usuario administrador inicial (contrasena guardada como hash SHA-256)
INSERT INTO usuarios (nombre, usuario, contrasena, id_rol)
    VALUES ('Administrador', 'admin',
            RAWTOHEX(STANDARD_HASH('Admin123*', 'SHA256')),
            (SELECT id_rol FROM roles WHERE nombre = 'ADMINISTRADOR'));

COMMIT;

-- ---------------------------------------------------------------------
-- 12. VERIFICACION
-- ---------------------------------------------------------------------
SELECT table_name FROM user_tables ORDER BY table_name;
SELECT constraint_type, COUNT(*) AS total
  FROM user_constraints
 WHERE table_name IN ('ROLES','USUARIOS','CLIENTES','CATEGORIAS','PRODUCTOS',
                      'CAJAS','VENTAS','DETALLE_VENTA','PAGOS_VENTA',
                      'MOVIMIENTOS_INVENTARIO','FACTURAS','AUDITORIA')
 GROUP BY constraint_type;
