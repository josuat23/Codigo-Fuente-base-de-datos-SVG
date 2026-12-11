---------------------------------------------------
-- PKG_AUDITORIA: registro y consulta de eventos (RF16)
-- ---------------------------------------------------------------------
CREATE OR REPLACE PACKAGE pkg_auditoria AS
    -- Se usa desde los demas paquetes, dentro de su transaccion (no hace COMMIT)
    PROCEDURE registrar (p_id_usuario  IN NUMBER,
                         p_evento      IN VARCHAR2,
                         p_tabla       IN VARCHAR2,
                         p_id_registro IN NUMBER,
                         p_descripcion IN VARCHAR2);

    PROCEDURE sp_listar (p_evento     IN VARCHAR2 DEFAULT NULL,
                         p_id_usuario IN NUMBER   DEFAULT NULL,
                         p_desde      IN VARCHAR2 DEFAULT NULL,
                         p_hasta      IN VARCHAR2 DEFAULT NULL,
                         p_cursor     OUT SYS_REFCURSOR);
END pkg_auditoria;
/

CREATE OR REPLACE PACKAGE BODY pkg_auditoria AS

    PROCEDURE registrar (p_id_usuario  IN NUMBER,
                         p_evento      IN VARCHAR2,
                         p_tabla       IN VARCHAR2,
                         p_id_registro IN NUMBER,
                         p_descripcion IN VARCHAR2) IS
    BEGIN
        INSERT INTO auditoria (id_usuario, evento, tabla_afectada, id_registro, descripcion)
        VALUES (p_id_usuario, p_evento, p_tabla, p_id_registro, SUBSTR(p_descripcion, 1, 400));
    END registrar;

    PROCEDURE sp_listar (p_evento     IN VARCHAR2 DEFAULT NULL,
                         p_id_usuario IN NUMBER   DEFAULT NULL,
                         p_desde      IN VARCHAR2 DEFAULT NULL,
                         p_hasta      IN VARCHAR2 DEFAULT NULL,
                         p_cursor     OUT SYS_REFCURSOR) IS
    BEGIN
        OPEN p_cursor FOR
            SELECT a.id_auditoria, a.fecha, u.usuario, a.evento, a.tabla_afectada, a.descripcion
              FROM auditoria a
              LEFT JOIN usuarios u ON u.id_usuario = a.id_usuario
             WHERE (p_evento IS NULL OR a.evento = p_evento)
               AND (p_id_usuario IS NULL OR a.id_usuario = p_id_usuario)
               AND (p_desde IS NULL OR TRUNC(a.fecha) >= TO_DATE(p_desde, 'YYYY-MM-DD'))
               AND (p_hasta IS NULL OR TRUNC(a.fecha) <= TO_DATE(p_hasta, 'YYYY-MM-DD'))
             ORDER BY a.fecha DESC, a.id_auditoria DESC
             FETCH FIRST 300 ROWS ONLY;
    END sp_listar;

END pkg_auditoria;
/

-- ---------------------------------------------------------------------
-- PKG_AUTH: inicio de sesion (RF01)
-- ---------------------------------------------------------------------
CREATE OR REPLACE PACKAGE pkg_auth AS
    PROCEDURE sp_login (p_usuario IN VARCHAR2,
                        p_clave   IN VARCHAR2,
                        p_cursor  OUT SYS_REFCURSOR);
END pkg_auth;
/

CREATE OR REPLACE PACKAGE BODY pkg_auth AS

    PROCEDURE sp_login (p_usuario IN VARCHAR2,
                        p_clave   IN VARCHAR2,
                        p_cursor  OUT SYS_REFCURSOR) IS
        v_id     usuarios.id_usuario%TYPE;
        v_hash   usuarios.contrasena%TYPE;
        v_estado usuarios.estado%TYPE;
    BEGIN
        BEGIN
            SELECT id_usuario, contrasena, estado
              INTO v_id, v_hash, v_estado
              FROM usuarios
             WHERE usuario = TRIM(p_usuario);
        EXCEPTION
            WHEN NO_DATA_FOUND THEN v_id := NULL;
        END;

        IF v_id IS NULL OR p_clave IS NULL
           OR UPPER(v_hash) <> RAWTOHEX(STANDARD_HASH(p_clave, 'SHA256')) THEN
            pkg_auditoria.registrar(v_id, 'INICIO_SESION', 'USUARIOS', v_id,
                                    'Intento fallido (' || SUBSTR(p_usuario, 1, 40) || ')');
            COMMIT;  -- se conserva el intento fallido aunque luego se lance el error
            RAISE_APPLICATION_ERROR(-20401, 'Usuario o clave incorrectos.');
        ELSIF v_estado <> 'ACTIVO' THEN
            pkg_auditoria.registrar(v_id, 'INICIO_SESION', 'USUARIOS', v_id,
                                    'Intento fallido (usuario inactivo)');
            COMMIT;
            RAISE_APPLICATION_ERROR(-20403, 'Usuario inactivo. Comuniquese con el administrador.');
        END IF;

        UPDATE usuarios SET ultimo_acceso = SYSTIMESTAMP WHERE id_usuario = v_id;
        pkg_auditoria.registrar(v_id, 'INICIO_SESION', 'USUARIOS', v_id, 'Ingreso exitoso');
        COMMIT;

        OPEN p_cursor FOR
            SELECT u.id_usuario AS id, u.nombre, u.usuario, r.nombre AS rol
              FROM usuarios u
              JOIN roles r ON r.id_rol = u.id_rol
             WHERE u.id_usuario = v_id;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END sp_login;

END pkg_auth;
/

-- ---------------------------------------------------------------------
-- PKG_USUARIOS: administracion de usuarios (RF02)
-- ---------------------------------------------------------------------
CREATE OR REPLACE PACKAGE pkg_usuarios AS
    PROCEDURE sp_listar (p_cursor OUT SYS_REFCURSOR);

    PROCEDURE sp_roles (p_cursor OUT SYS_REFCURSOR);

    PROCEDURE sp_insertar (p_admin      IN NUMBER,
                           p_nombre     IN VARCHAR2,
                           p_usuario    IN VARCHAR2,
                           p_clave      IN VARCHAR2,
                           p_id_rol     IN NUMBER,
                           p_estado     IN VARCHAR2,
                           p_id_usuario OUT NUMBER);

    PROCEDURE sp_actualizar (p_admin      IN NUMBER,
                             p_id_usuario IN NUMBER,
                             p_nombre     IN VARCHAR2,
                             p_usuario    IN VARCHAR2,
                             p_clave      IN VARCHAR2,
                             p_id_rol     IN NUMBER,
                             p_estado     IN VARCHAR2);
END pkg_usuarios;
/

CREATE OR REPLACE PACKAGE BODY pkg_usuarios AS

    PROCEDURE validar (p_nombre IN VARCHAR2, p_usuario IN VARCHAR2, p_estado IN VARCHAR2) IS
    BEGIN
        IF p_nombre IS NULL OR TRIM(p_nombre) IS NULL THEN
            RAISE_APPLICATION_ERROR(-20001, 'El nombre es obligatorio.');
        END IF;
        IF p_usuario IS NULL OR LENGTH(TRIM(p_usuario)) < 3 THEN
            RAISE_APPLICATION_ERROR(-20002, 'El usuario debe tener al menos 3 caracteres.');
        END IF;
        IF p_estado IS NULL OR p_estado NOT IN ('ACTIVO', 'INACTIVO') THEN
            RAISE_APPLICATION_ERROR(-20002, 'El estado debe ser ACTIVO o INACTIVO.');
        END IF;
    END validar;

    PROCEDURE sp_listar (p_cursor OUT SYS_REFCURSOR) IS
    BEGIN
        OPEN p_cursor FOR
            SELECT u.id_usuario, u.nombre, u.usuario, u.id_rol, r.nombre AS rol, u.estado,
                   u.fecha_creacion, u.ultimo_acceso
              FROM usuarios u
              JOIN roles r ON r.id_rol = u.id_rol
             ORDER BY u.nombre;
    END sp_listar;

    PROCEDURE sp_roles (p_cursor OUT SYS_REFCURSOR) IS
    BEGIN
        OPEN p_cursor FOR SELECT id_rol, nombre FROM roles ORDER BY id_rol;
    END sp_roles;

    PROCEDURE sp_insertar (p_admin      IN NUMBER,
                           p_nombre     IN VARCHAR2,
                           p_usuario    IN VARCHAR2,
                           p_clave      IN VARCHAR2,
                           p_id_rol     IN NUMBER,
                           p_estado     IN VARCHAR2,
                           p_id_usuario OUT NUMBER) IS
    BEGIN
        validar(p_nombre, p_usuario, p_estado);
        IF p_clave IS NULL OR LENGTH(p_clave) < 6 THEN
            RAISE_APPLICATION_ERROR(-20002, 'La clave debe tener al menos 6 caracteres.');
        END IF;
        INSERT INTO usuarios (nombre, usuario, contrasena, id_rol, estado)
        VALUES (TRIM(p_nombre), TRIM(p_usuario), RAWTOHEX(STANDARD_HASH(p_clave, 'SHA256')), p_id_rol, p_estado)
        RETURNING id_usuario INTO p_id_usuario;
        pkg_auditoria.registrar(p_admin, 'CAMBIO_USUARIO', 'USUARIOS', p_id_usuario,
                                'Usuario creado: ' || TRIM(p_usuario));
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END sp_insertar;

    PROCEDURE sp_actualizar (p_admin      IN NUMBER,
                             p_id_usuario IN NUMBER,
                             p_nombre     IN VARCHAR2,
                             p_usuario    IN VARCHAR2,
                             p_clave      IN VARCHAR2,
                             p_id_rol     IN NUMBER,
                             p_estado     IN VARCHAR2) IS
    BEGIN
        validar(p_nombre, p_usuario, p_estado);
        IF p_clave IS NOT NULL AND LENGTH(p_clave) < 6 THEN
            RAISE_APPLICATION_ERROR(-20002, 'La clave debe tener al menos 6 caracteres.');
        END IF;
        IF p_id_usuario = p_admin AND p_estado <> 'ACTIVO' THEN
            RAISE_APPLICATION_ERROR(-20003, 'No puede desactivar su propio usuario.');
        END IF;
        UPDATE usuarios
           SET nombre = TRIM(p_nombre),
               usuario = TRIM(p_usuario),
               id_rol = p_id_rol,
               estado = p_estado,
               contrasena = CASE WHEN p_clave IS NULL THEN contrasena
                                 ELSE RAWTOHEX(STANDARD_HASH(p_clave, 'SHA256')) END
         WHERE id_usuario = p_id_usuario;
        IF SQL%ROWCOUNT = 0 THEN
            RAISE_APPLICATION_ERROR(-20404, 'No existe un usuario con ID ' || p_id_usuario || '.');
        END IF;
        pkg_auditoria.registrar(p_admin, 'CAMBIO_USUARIO', 'USUARIOS', p_id_usuario,
                                'Usuario ' || TRIM(p_usuario) || ' modificado (estado ' || p_estado || ')'
                                || CASE WHEN p_clave IS NULL THEN '' ELSE '; clave cambiada' END);
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END sp_actualizar;

END pkg_usuarios;
/

-- ---------------------------------------------------------------------
-- PKG_PRODUCTOS: productos y categorias (RF04)
-- ---------------------------------------------------------------------
CREATE OR REPLACE PACKAGE pkg_productos AS
    PROCEDURE sp_listar (p_texto        IN VARCHAR2 DEFAULT NULL,
                         p_id_categoria IN NUMBER   DEFAULT NULL,
                         p_cursor       OUT SYS_REFCURSOR);

    PROCEDURE sp_buscar (p_texto  IN VARCHAR2 DEFAULT NULL,
                         p_cursor OUT SYS_REFCURSOR);

    PROCEDURE sp_insertar (p_id_usuario    IN NUMBER,
                           p_codigo        IN VARCHAR2,
                           p_nombre        IN VARCHAR2,
                           p_descripcion   IN VARCHAR2,
                           p_precio_compra IN NUMBER,
                           p_precio_venta  IN NUMBER,
                           p_stock_minimo  IN NUMBER,
                           p_id_categoria  IN NUMBER,
                           p_estado        IN VARCHAR2,
                           p_id_producto   OUT NUMBER);

    PROCEDURE sp_actualizar (p_id_usuario    IN NUMBER,
                             p_id_producto   IN NUMBER,
                             p_codigo        IN VARCHAR2,
                             p_nombre        IN VARCHAR2,
                             p_descripcion   IN VARCHAR2,
                             p_precio_compra IN NUMBER,
                             p_precio_venta  IN NUMBER,
                             p_stock_minimo  IN NUMBER,
                             p_id_categoria  IN NUMBER,
                             p_estado        IN VARCHAR2);

    -- Eliminacion logica
    PROCEDURE sp_desactivar (p_id_usuario  IN NUMBER,
                             p_id_producto IN NUMBER);

    PROCEDURE sp_categorias (p_cursor OUT SYS_REFCURSOR);

    PROCEDURE sp_crear_categoria (p_nombre       IN VARCHAR2,
                                  p_id_categoria OUT NUMBER);
END pkg_productos;
/

CREATE OR REPLACE PACKAGE BODY pkg_productos AS

    PROCEDURE validar (p_codigo IN VARCHAR2, p_nombre IN VARCHAR2, p_precio_compra IN NUMBER,
                       p_precio_venta IN NUMBER, p_stock_minimo IN NUMBER, p_estado IN VARCHAR2) IS
    BEGIN
        IF p_codigo IS NULL OR TRIM(p_codigo) IS NULL THEN
            RAISE_APPLICATION_ERROR(-20001, 'El codigo del producto es obligatorio.');
        END IF;
        IF p_nombre IS NULL OR TRIM(p_nombre) IS NULL THEN
            RAISE_APPLICATION_ERROR(-20001, 'El nombre del producto es obligatorio.');
        END IF;
        IF p_precio_compra IS NULL OR p_precio_compra < 0 THEN
            RAISE_APPLICATION_ERROR(-20002, 'El precio de compra no es valido.');
        END IF;
        IF p_precio_venta IS NULL OR p_precio_venta <= p_precio_compra THEN
            RAISE_APPLICATION_ERROR(-20003, 'El precio de venta debe ser mayor al precio de compra.');
        END IF;
        IF p_stock_minimo IS NULL OR p_stock_minimo < 0 OR p_stock_minimo <> TRUNC(p_stock_minimo) THEN
            RAISE_APPLICATION_ERROR(-20002, 'El stock minimo debe ser un entero mayor o igual a cero.');
        END IF;
        IF p_estado IS NULL OR p_estado NOT IN ('ACTIVO', 'INACTIVO') THEN
            RAISE_APPLICATION_ERROR(-20002, 'El estado debe ser ACTIVO o INACTIVO.');
        END IF;
    END validar;

    PROCEDURE sp_listar (p_texto        IN VARCHAR2 DEFAULT NULL,
                         p_id_categoria IN NUMBER   DEFAULT NULL,
                         p_cursor       OUT SYS_REFCURSOR) IS
    BEGIN
        OPEN p_cursor FOR
            SELECT p.id_producto, p.codigo_producto, p.nombre, p.descripcion, p.precio_compra,
                   p.precio_venta, p.stock, p.stock_minimo, p.id_categoria, c.nombre AS categoria, p.estado
              FROM productos p
              JOIN categorias c ON c.id_categoria = p.id_categoria
             WHERE (p_texto IS NULL
                    OR UPPER(p.nombre) LIKE '%' || UPPER(p_texto) || '%'
                    OR UPPER(p.codigo_producto) LIKE '%' || UPPER(p_texto) || '%')
               AND (p_id_categoria IS NULL OR p.id_categoria = p_id_categoria)
             ORDER BY p.nombre
             FETCH FIRST 500 ROWS ONLY;
    END sp_listar;

    PROCEDURE sp_buscar (p_texto  IN VARCHAR2 DEFAULT NULL,
                         p_cursor OUT SYS_REFCURSOR) IS
    BEGIN
        OPEN p_cursor FOR
            SELECT p.id_producto, p.codigo_producto, p.nombre, p.precio_venta, p.stock
              FROM productos p
             WHERE p.estado = 'ACTIVO'
               AND (p_texto IS NULL
                    OR UPPER(p.nombre) LIKE '%' || UPPER(p_texto) || '%'
                    OR UPPER(p.codigo_producto) LIKE '%' || UPPER(p_texto) || '%')
             ORDER BY p.nombre
             FETCH FIRST 20 ROWS ONLY;
    END sp_buscar;

    PROCEDURE sp_insertar (p_id_usuario    IN NUMBER,
                           p_codigo        IN VARCHAR2,
                           p_nombre        IN VARCHAR2,
                           p_descripcion   IN VARCHAR2,
                           p_precio_compra IN NUMBER,
                           p_precio_venta  IN NUMBER,
                           p_stock_minimo  IN NUMBER,
                           p_id_categoria  IN NUMBER,
                           p_estado        IN VARCHAR2,
                           p_id_producto   OUT NUMBER) IS
    BEGIN
        validar(p_codigo, p_nombre, p_precio_compra, p_precio_venta, p_stock_minimo, p_estado);
        INSERT INTO productos (codigo_producto, nombre, descripcion, precio_compra, precio_venta,
                               stock_minimo, id_categoria, estado)
        VALUES (TRIM(p_codigo), TRIM(p_nombre), TRIM(p_descripcion), p_precio_compra, p_precio_venta,
                p_stock_minimo, p_id_categoria, p_estado)
        RETURNING id_producto INTO p_id_producto;
        pkg_auditoria.registrar(p_id_usuario, 'CAMBIO_PRODUCTO', 'PRODUCTOS', p_id_producto,
                                'Producto creado: ' || TRIM(p_codigo) || ' - ' || TRIM(p_nombre));
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END sp_insertar;

    PROCEDURE sp_actualizar (p_id_usuario    IN NUMBER,
                             p_id_producto   IN NUMBER,
                             p_codigo        IN VARCHAR2,
                             p_nombre        IN VARCHAR2,
                             p_descripcion   IN VARCHAR2,
                             p_precio_compra IN NUMBER,
                             p_precio_venta  IN NUMBER,
                             p_stock_minimo  IN NUMBER,
                             p_id_categoria  IN NUMBER,
                             p_estado        IN VARCHAR2) IS
        v_pc      productos.precio_compra%TYPE;
        v_pv      productos.precio_venta%TYPE;
        v_estado  productos.estado%TYPE;
        v_cambios VARCHAR2(300);
    BEGIN
        validar(p_codigo, p_nombre, p_precio_compra, p_precio_venta, p_stock_minimo, p_estado);
        BEGIN
            SELECT precio_compra, precio_venta, estado
              INTO v_pc, v_pv, v_estado
              FROM productos
             WHERE id_producto = p_id_producto
               FOR UPDATE;
        EXCEPTION
            WHEN NO_DATA_FOUND THEN
                RAISE_APPLICATION_ERROR(-20404, 'No existe un producto con ID ' || p_id_producto || '.');
        END;
        IF v_pv <> p_precio_venta THEN
            v_cambios := v_cambios || ' precio de venta ' || v_pv || ' a ' || p_precio_venta || ';';
        END IF;
        IF v_pc <> p_precio_compra THEN
            v_cambios := v_cambios || ' precio de compra ' || v_pc || ' a ' || p_precio_compra || ';';
        END IF;
        IF v_estado <> p_estado THEN
            v_cambios := v_cambios || ' estado ' || v_estado || ' a ' || p_estado || ';';
        END IF;
        UPDATE productos
           SET codigo_producto = TRIM(p_codigo), nombre = TRIM(p_nombre), descripcion = TRIM(p_descripcion),
               precio_compra = p_precio_compra, precio_venta = p_precio_venta,
               stock_minimo = p_stock_minimo, id_categoria = p_id_categoria, estado = p_estado
         WHERE id_producto = p_id_producto;
        pkg_auditoria.registrar(p_id_usuario, 'CAMBIO_PRODUCTO', 'PRODUCTOS', p_id_producto,
                                'Producto ' || TRIM(p_codigo) || ' modificado.' || v_cambios);
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END sp_actualizar;

    PROCEDURE sp_desactivar (p_id_usuario  IN NUMBER,
                             p_id_producto IN NUMBER) IS
    BEGIN
        UPDATE productos SET estado = 'INACTIVO' WHERE id_producto = p_id_producto;
        IF SQL%ROWCOUNT = 0 THEN
            RAISE_APPLICATION_ERROR(-20404, 'No existe un producto con ID ' || p_id_producto || '.');
        END IF;
        pkg_auditoria.registrar(p_id_usuario, 'CAMBIO_PRODUCTO', 'PRODUCTOS', p_id_producto, 'Producto desactivado');
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END sp_desactivar;

    PROCEDURE sp_categorias (p_cursor OUT SYS_REFCURSOR) IS
    BEGIN
        OPEN p_cursor FOR SELECT id_categoria, nombre FROM categorias ORDER BY nombre;
    END sp_categorias;

    PROCEDURE sp_crear_categoria (p_nombre       IN VARCHAR2,
                                  p_id_categoria OUT NUMBER) IS
    BEGIN
        IF p_nombre IS NULL OR TRIM(p_nombre) IS NULL THEN
            RAISE_APPLICATION_ERROR(-20001, 'El nombre de la categoria es obligatorio.');
        END IF;
        INSERT INTO categorias (nombre) VALUES (TRIM(p_nombre))
        RETURNING id_categoria INTO p_id_categoria;
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END sp_crear_categoria;

END pkg_productos;
/

-- ---------------------------------------------------------------------
-- PKG_CLIENTES: clientes e historial de compras (RF03)
-- ---------------------------------------------------------------------
CREATE OR REPLACE PACKAGE pkg_clientes AS
    PROCEDURE sp_listar (p_texto  IN VARCHAR2 DEFAULT NULL,
                         p_cursor OUT SYS_REFCURSOR);

    PROCEDURE sp_insertar (p_nombre     IN VARCHAR2,
                           p_documento  IN VARCHAR2,
                           p_telefono   IN VARCHAR2,
                           p_email      IN VARCHAR2,
                           p_direccion  IN VARCHAR2,
                           p_id_cliente OUT NUMBER);

    PROCEDURE sp_actualizar (p_id_cliente IN NUMBER,
                             p_nombre     IN VARCHAR2,
                             p_documento  IN VARCHAR2,
                             p_telefono   IN VARCHAR2,
                             p_email      IN VARCHAR2,
                             p_direccion  IN VARCHAR2);

    PROCEDURE sp_historial (p_id_cliente     IN NUMBER,
                            p_facturas       OUT SYS_REFCURSOR,
                            p_total_comprado OUT NUMBER,
                            p_producto_top   OUT VARCHAR2);
END pkg_clientes;
/

CREATE OR REPLACE PACKAGE BODY pkg_clientes AS

    PROCEDURE validar (p_nombre IN VARCHAR2, p_documento IN VARCHAR2) IS
    BEGIN
        IF p_nombre IS NULL OR TRIM(p_nombre) IS NULL THEN
            RAISE_APPLICATION_ERROR(-20001, 'El nombre del cliente es obligatorio.');
        END IF;
        IF p_documento IS NULL OR TRIM(p_documento) IS NULL THEN
            RAISE_APPLICATION_ERROR(-20001, 'El documento del cliente es obligatorio.');
        END IF;
    END validar;

    PROCEDURE sp_listar (p_texto  IN VARCHAR2 DEFAULT NULL,
                         p_cursor OUT SYS_REFCURSOR) IS
    BEGIN
        OPEN p_cursor FOR
            SELECT c.id_cliente, c.nombre, c.documento, c.telefono, c.email, c.direccion, c.fecha_registro,
                   (SELECT COUNT(*) FROM ventas v
                     WHERE v.id_cliente = c.id_cliente AND v.estado = 'COMPLETADA') AS compras
              FROM clientes c
             WHERE p_texto IS NULL
                OR UPPER(c.nombre) LIKE '%' || UPPER(p_texto) || '%'
                OR UPPER(c.documento) LIKE '%' || UPPER(p_texto) || '%'
             ORDER BY c.nombre
             FETCH FIRST 200 ROWS ONLY;
    END sp_listar;

    PROCEDURE sp_insertar (p_nombre     IN VARCHAR2,
                           p_documento  IN VARCHAR2,
                           p_telefono   IN VARCHAR2,
                           p_email      IN VARCHAR2,
                           p_direccion  IN VARCHAR2,
                           p_id_cliente OUT NUMBER) IS
    BEGIN
        validar(p_nombre, p_documento);
        INSERT INTO clientes (nombre, documento, telefono, email, direccion)
        VALUES (TRIM(p_nombre), TRIM(p_documento), TRIM(p_telefono), TRIM(p_email), TRIM(p_direccion))
        RETURNING id_cliente INTO p_id_cliente;
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END sp_insertar;

    PROCEDURE sp_actualizar (p_id_cliente IN NUMBER,
                             p_nombre     IN VARCHAR2,
                             p_documento  IN VARCHAR2,
                             p_telefono   IN VARCHAR2,
                             p_email      IN VARCHAR2,
                             p_direccion  IN VARCHAR2) IS
        v_doc clientes.documento%TYPE;
    BEGIN
        validar(p_nombre, p_documento);
        BEGIN
            SELECT documento INTO v_doc FROM clientes WHERE id_cliente = p_id_cliente FOR UPDATE;
        EXCEPTION
            WHEN NO_DATA_FOUND THEN
                RAISE_APPLICATION_ERROR(-20404, 'No existe un cliente con ID ' || p_id_cliente || '.');
        END;
        IF v_doc = '0000000000' THEN
            RAISE_APPLICATION_ERROR(-20003, 'El cliente Consumidor Final no se puede modificar.');
        END IF;
        UPDATE clientes
           SET nombre = TRIM(p_nombre), documento = TRIM(p_documento), telefono = TRIM(p_telefono),
               email = TRIM(p_email), direccion = TRIM(p_direccion)
         WHERE id_cliente = p_id_cliente;
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END sp_actualizar;

    PROCEDURE sp_historial (p_id_cliente     IN NUMBER,
                            p_facturas       OUT SYS_REFCURSOR,
                            p_total_comprado OUT NUMBER,
                            p_producto_top   OUT VARCHAR2) IS
    BEGIN
        OPEN p_facturas FOR
            SELECT f.id_factura, f.numero_factura, f.fecha_emision, f.total, v.metodo_pago, f.estado
              FROM facturas f
              JOIN ventas v ON v.id_venta = f.id_venta
             WHERE v.id_cliente = p_id_cliente
             ORDER BY f.fecha_emision DESC
             FETCH FIRST 50 ROWS ONLY;

        SELECT NVL(SUM(total), 0) INTO p_total_comprado
          FROM ventas
         WHERE id_cliente = p_id_cliente AND estado = 'COMPLETADA';

        BEGIN
            SELECT nombre INTO p_producto_top
              FROM (SELECT p.nombre
                      FROM detalle_venta d
                      JOIN ventas v ON v.id_venta = d.id_venta
                      JOIN productos p ON p.id_producto = d.id_producto
                     WHERE v.id_cliente = p_id_cliente AND v.estado = 'COMPLETADA'
                     GROUP BY p.nombre
                     ORDER BY SUM(d.cantidad) DESC)
             WHERE ROWNUM = 1;
        EXCEPTION
            WHEN NO_DATA_FOUND THEN p_producto_top := NULL;
        END;
    END sp_historial;

END pkg_clientes;
/

-- ---------------------------------------------------------------------
-- PKG_INVENTARIO: existencias y movimientos (RF05, RF06)
-- ---------------------------------------------------------------------
CREATE OR REPLACE PACKAGE pkg_inventario AS
    PROCEDURE sp_existencias (p_cursor OUT SYS_REFCURSOR);

    PROCEDURE sp_movimientos (p_id_producto IN NUMBER DEFAULT NULL,
                              p_cursor      OUT SYS_REFCURSOR);

    PROCEDURE sp_registrar_movimiento (p_id_usuario       IN NUMBER,
                                       p_id_producto      IN NUMBER,
                                       p_tipo             IN VARCHAR2,
                                       p_motivo           IN VARCHAR2,
                                       p_cantidad         IN NUMBER,
                                       p_observacion      IN VARCHAR2,
                                       p_stock_resultante OUT NUMBER);
END pkg_inventario;
/

CREATE OR REPLACE PACKAGE BODY pkg_inventario AS

    PROCEDURE sp_existencias (p_cursor OUT SYS_REFCURSOR) IS
    BEGIN
        OPEN p_cursor FOR
            SELECT id_producto, codigo_producto, nombre, stock, stock_minimo, estado,
                   CASE WHEN stock <= stock_minimo THEN 'BAJO' ELSE 'OK' END AS estado_stock
              FROM productos
             ORDER BY nombre
             FETCH FIRST 500 ROWS ONLY;
    END sp_existencias;

    PROCEDURE sp_movimientos (p_id_producto IN NUMBER DEFAULT NULL,
                              p_cursor      OUT SYS_REFCURSOR) IS
    BEGIN
        OPEN p_cursor FOR
            SELECT m.id_movimiento, m.fecha, p.codigo_producto, p.nombre AS producto, m.tipo, m.motivo,
                   m.cantidad, m.stock_anterior, m.stock_resultante, u.nombre AS usuario, m.observacion
              FROM movimientos_inventario m
              JOIN productos p ON p.id_producto = m.id_producto
              JOIN usuarios u ON u.id_usuario = m.id_usuario
             WHERE p_id_producto IS NULL OR m.id_producto = p_id_producto
             ORDER BY m.fecha DESC, m.id_movimiento DESC
             FETCH FIRST 200 ROWS ONLY;
    END sp_movimientos;

    PROCEDURE sp_registrar_movimiento (p_id_usuario       IN NUMBER,
                                       p_id_producto      IN NUMBER,
                                       p_tipo             IN VARCHAR2,
                                       p_motivo           IN VARCHAR2,
                                       p_cantidad         IN NUMBER,
                                       p_observacion      IN VARCHAR2,
                                       p_stock_resultante OUT NUMBER) IS
        v_codigo   productos.codigo_producto%TYPE;
        v_anterior productos.stock%TYPE;
    BEGIN
        IF p_tipo IS NULL OR p_tipo NOT IN ('ENTRADA', 'SALIDA') THEN
            RAISE_APPLICATION_ERROR(-20002, 'El tipo debe ser ENTRADA o SALIDA.');
        END IF;
        IF (p_tipo = 'ENTRADA' AND (p_motivo IS NULL OR p_motivo NOT IN ('COMPRA', 'DEVOLUCION', 'AJUSTE')))
           OR (p_tipo = 'SALIDA' AND (p_motivo IS NULL OR p_motivo NOT IN ('PERDIDA', 'AJUSTE'))) THEN
            RAISE_APPLICATION_ERROR(-20002, 'El motivo no corresponde al tipo de movimiento.');
        END IF;
        IF p_cantidad IS NULL OR p_cantidad <= 0 OR p_cantidad <> TRUNC(p_cantidad) THEN
            RAISE_APPLICATION_ERROR(-20002, 'La cantidad debe ser un entero mayor a cero.');
        END IF;
        BEGIN
            SELECT codigo_producto, stock INTO v_codigo, v_anterior
              FROM productos
             WHERE id_producto = p_id_producto
               FOR UPDATE;
        EXCEPTION
            WHEN NO_DATA_FOUND THEN
                RAISE_APPLICATION_ERROR(-20404, 'No existe un producto con ID ' || p_id_producto || '.');
        END;
        IF p_tipo = 'ENTRADA' THEN
            p_stock_resultante := v_anterior + p_cantidad;
        ELSE
            p_stock_resultante := v_anterior - p_cantidad;
        END IF;
        IF p_stock_resultante < 0 THEN  -- regla RF05: el inventario nunca puede ser negativo
            RAISE_APPLICATION_ERROR(-20003, 'El inventario no puede quedar negativo (stock actual: ' || v_anterior || ').');
        END IF;
        UPDATE productos SET stock = p_stock_resultante WHERE id_producto = p_id_producto;
        INSERT INTO movimientos_inventario (id_producto, tipo, motivo, cantidad, stock_anterior,
                                            stock_resultante, id_usuario, observacion)
        VALUES (p_id_producto, p_tipo, p_motivo, p_cantidad, v_anterior,
                p_stock_resultante, p_id_usuario, TRIM(p_observacion));
        pkg_auditoria.registrar(p_id_usuario, 'CAMBIO_INVENTARIO', 'MOVIMIENTOS_INVENTARIO', p_id_producto,
                                p_tipo || ' ' || p_motivo || ' de ' || p_cantidad || ' und en ' || v_codigo
                                || ' (stock ' || v_anterior || ' a ' || p_stock_resultante || ')');
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END sp_registrar_movimiento;

END pkg_inventario;
/

-- ---------------------------------------------------------------------
-- PKG_CAJA: apertura, resumen y cierre de caja (RF11, RF12)
-- ---------------------------------------------------------------------
CREATE OR REPLACE PACKAGE pkg_caja AS
    -- Devuelve 0 o 1 fila: el resumen de la caja abierta del usuario
    PROCEDURE sp_actual (p_id_usuario IN NUMBER,
                         p_cursor     OUT SYS_REFCURSOR);

    PROCEDURE sp_abrir (p_id_usuario     IN NUMBER,
                        p_monto_inicial  IN NUMBER,
                        p_id_caja        OUT NUMBER);

    -- Cierra la caja y devuelve 1 fila con el resumen final
    PROCEDURE sp_cerrar (p_id_usuario     IN NUMBER,
                         p_monto_contado  IN NUMBER,
                         p_cursor         OUT SYS_REFCURSOR);

    PROCEDURE sp_historial (p_cursor OUT SYS_REFCURSOR);
END pkg_caja;
/

CREATE OR REPLACE PACKAGE BODY pkg_caja AS

    -- Las ventas anuladas no se cuentan
    PROCEDURE resumen_caja (p_id_caja IN NUMBER, p_cursor OUT SYS_REFCURSOR) IS
    BEGIN
        OPEN p_cursor FOR
            SELECT t.*, t.monto_inicial + t.ventas_efectivo AS total_esperado
              FROM (SELECT c.id_caja, c.fecha_apertura, c.monto_inicial,
                           (SELECT COUNT(*) FROM ventas v
                             WHERE v.id_caja = c.id_caja AND v.estado = 'COMPLETADA') AS ventas,
                           (SELECT NVL(SUM(v.total), 0) FROM ventas v
                             WHERE v.id_caja = c.id_caja AND v.estado = 'COMPLETADA') AS total_ventas,
                           (SELECT NVL(SUM(p.monto), 0) FROM pagos_venta p
                              JOIN ventas v ON v.id_venta = p.id_venta
                             WHERE v.id_caja = c.id_caja AND v.estado = 'COMPLETADA'
                               AND p.metodo = 'EFECTIVO') AS ventas_efectivo,
                           (SELECT NVL(SUM(p.monto), 0) FROM pagos_venta p
                              JOIN ventas v ON v.id_venta = p.id_venta
                             WHERE v.id_caja = c.id_caja AND v.estado = 'COMPLETADA'
                               AND p.metodo = 'TARJETA') AS ventas_tarjeta,
                           (SELECT NVL(SUM(p.monto), 0) FROM pagos_venta p
                              JOIN ventas v ON v.id_venta = p.id_venta
                             WHERE v.id_caja = c.id_caja AND v.estado = 'COMPLETADA'
                               AND p.metodo = 'TRANSFERENCIA') AS ventas_transferencia
                      FROM cajas c
                     WHERE c.id_caja = p_id_caja) t;
    END resumen_caja;

    PROCEDURE sp_actual (p_id_usuario IN NUMBER,
                         p_cursor     OUT SYS_REFCURSOR) IS
        v_id cajas.id_caja%TYPE;
    BEGIN
        BEGIN
            SELECT id_caja INTO v_id
              FROM cajas
             WHERE id_usuario = p_id_usuario AND estado = 'ABIERTA';
        EXCEPTION
            WHEN NO_DATA_FOUND THEN v_id := NULL;  -- sin caja abierta: cursor vacio
        END;
        resumen_caja(v_id, p_cursor);
    END sp_actual;

    PROCEDURE sp_abrir (p_id_usuario     IN NUMBER,
                        p_monto_inicial  IN NUMBER,
                        p_id_caja        OUT NUMBER) IS
        v_abiertas NUMBER;
    BEGIN
        IF p_monto_inicial IS NULL OR p_monto_inicial < 0 THEN
            RAISE_APPLICATION_ERROR(-20002, 'El monto inicial no es valido.');
        END IF;
        SELECT COUNT(*) INTO v_abiertas FROM cajas WHERE id_usuario = p_id_usuario AND estado = 'ABIERTA';
        IF v_abiertas > 0 THEN
            RAISE_APPLICATION_ERROR(-20010, 'Ya tiene una caja abierta.');
        END IF;
        INSERT INTO cajas (id_usuario, monto_inicial) VALUES (p_id_usuario, p_monto_inicial)
        RETURNING id_caja INTO p_id_caja;
        pkg_auditoria.registrar(p_id_usuario, 'APERTURA_CAJA', 'CAJAS', p_id_caja,
                                'Caja #' || p_id_caja || ', monto inicial ' || p_monto_inicial);
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END sp_abrir;

    PROCEDURE sp_cerrar (p_id_usuario     IN NUMBER,
                         p_monto_contado  IN NUMBER,
                         p_cursor         OUT SYS_REFCURSOR) IS
        v_id        cajas.id_caja%TYPE;
        v_apertura  cajas.fecha_apertura%TYPE;
        v_inicial   cajas.monto_inicial%TYPE;
        v_total     NUMBER;
        v_ventas    NUMBER;
        v_ef        NUMBER;
        v_ta        NUMBER;
        v_tr        NUMBER;
        v_esperado  NUMBER;
        v_dif       NUMBER;
    BEGIN
        IF p_monto_contado IS NULL OR p_monto_contado < 0 THEN
            RAISE_APPLICATION_ERROR(-20002, 'El efectivo contado no es valido.');
        END IF;
        BEGIN
            SELECT id_caja, fecha_apertura, monto_inicial
              INTO v_id, v_apertura, v_inicial
              FROM cajas
             WHERE id_usuario = p_id_usuario AND estado = 'ABIERTA'
               FOR UPDATE;
        EXCEPTION
            WHEN NO_DATA_FOUND THEN
                RAISE_APPLICATION_ERROR(-20010, 'No tiene una caja abierta.');
        END;

        SELECT NVL(SUM(total), 0), COUNT(*) INTO v_total, v_ventas
          FROM ventas
         WHERE id_caja = v_id AND estado = 'COMPLETADA';

        SELECT NVL(SUM(CASE WHEN p.metodo = 'EFECTIVO' THEN p.monto END), 0),
               NVL(SUM(CASE WHEN p.metodo = 'TARJETA' THEN p.monto END), 0),
               NVL(SUM(CASE WHEN p.metodo = 'TRANSFERENCIA' THEN p.monto END), 0)
          INTO v_ef, v_ta, v_tr
          FROM pagos_venta p
          JOIN ventas v ON v.id_venta = p.id_venta
         WHERE v.id_caja = v_id AND v.estado = 'COMPLETADA';

        v_esperado := v_inicial + v_ef;
        v_dif := p_monto_contado - v_esperado;

        UPDATE cajas
           SET fecha_cierre = SYSTIMESTAMP, total_ventas = v_total, ventas_efectivo = v_ef,
               ventas_tarjeta = v_ta, total_esperado = v_esperado, monto_contado = p_monto_contado,
               diferencia = v_dif, estado = 'CERRADA'
         WHERE id_caja = v_id;

        pkg_auditoria.registrar(p_id_usuario, 'CIERRE_CAJA', 'CAJAS', v_id,
                                'Caja #' || v_id || ' cerrada, diferencia ' || v_dif);
        COMMIT;

        OPEN p_cursor FOR
            SELECT v_id AS id_caja, v_apertura AS fecha_apertura, v_inicial AS monto_inicial,
                   v_ventas AS ventas, v_total AS total_ventas, v_ef AS ventas_efectivo,
                   v_ta AS ventas_tarjeta, v_tr AS ventas_transferencia, v_esperado AS total_esperado,
                   p_monto_contado AS monto_contado, v_dif AS diferencia
              FROM dual;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END sp_cerrar;

    PROCEDURE sp_historial (p_cursor OUT SYS_REFCURSOR) IS
    BEGIN
        OPEN p_cursor FOR
            SELECT c.id_caja, u.nombre AS cajero, c.fecha_apertura, c.fecha_cierre, c.monto_inicial,
                   c.total_ventas, c.total_esperado, c.monto_contado, c.diferencia, c.estado
              FROM cajas c
              JOIN usuarios u ON u.id_usuario = c.id_usuario
             ORDER BY c.fecha_apertura DESC
             FETCH FIRST 50 ROWS ONLY;
    END sp_historial;

END pkg_caja;
/

-- ---------------------------------------------------------------------
-- PKG_VENTAS: punto de venta (RF07, RF08, RF09, RF10)
-- ---------------------------------------------------------------------
CREATE OR REPLACE PACKAGE pkg_ventas AS
    -- Tasa de impuestos en puntos basicos (1900 = 19 %). Cambiela aqui si es otra.
    c_iva_bp CONSTANT NUMBER := 1900;

    FUNCTION fn_iva_bp RETURN NUMBER;

    -- p_items: JSON  [{"id_producto":1,"cantidad":2}, ...]
    -- p_pagos: JSON  [{"metodo":"EFECTIVO","monto":5000}, ...]  (solo si p_metodo = 'MIXTO')
    PROCEDURE sp_registrar_venta (p_id_usuario IN NUMBER,
                                  p_id_cliente IN NUMBER,
                                  p_metodo     IN VARCHAR2,
                                  p_items      IN VARCHAR2,
                                  p_pagos      IN VARCHAR2,
                                  p_id_factura OUT NUMBER);
END pkg_ventas;
/

CREATE OR REPLACE PACKAGE BODY pkg_ventas AS

    FUNCTION fn_iva_bp RETURN NUMBER IS
    BEGIN
        RETURN c_iva_bp;
    END fn_iva_bp;

    PROCEDURE sp_registrar_venta (p_id_usuario IN NUMBER,
                                  p_id_cliente IN NUMBER,
                                  p_metodo     IN VARCHAR2,
                                  p_items      IN VARCHAR2,
                                  p_pagos      IN VARCHAR2,
                                  p_id_factura OUT NUMBER) IS
        TYPE t_linea IS RECORD (id_producto NUMBER, cantidad NUMBER, stock NUMBER, precio NUMBER);
        TYPE t_lineas IS TABLE OF t_linea INDEX BY PLS_INTEGER;
        v_lineas     t_lineas;
        v_n          PLS_INTEGER := 0;
        v_caja       NUMBER;
        v_cliente    NUMBER := p_id_cliente;
        v_prod       productos%ROWTYPE;
        v_sub        NUMBER := 0;
        v_imp        NUMBER;
        v_total      NUMBER;
        v_id_venta   NUMBER;
        v_suma_pagos NUMBER := 0;
        v_n_metodos  NUMBER := 0;
    BEGIN
        IF p_metodo IS NULL OR p_metodo NOT IN ('EFECTIVO', 'TARJETA', 'TRANSFERENCIA', 'MIXTO') THEN
            RAISE_APPLICATION_ERROR(-20002, 'El metodo de pago no es valido.');
        END IF;

        -- 1. Caja abierta del cajero
        BEGIN
            SELECT id_caja INTO v_caja
              FROM cajas
             WHERE id_usuario = p_id_usuario AND estado = 'ABIERTA';
        EXCEPTION
            WHEN NO_DATA_FOUND THEN
                RAISE_APPLICATION_ERROR(-20010, 'Debe abrir caja antes de registrar ventas.');
        END;

        -- 2. Cliente (por defecto Consumidor Final)
        IF v_cliente IS NULL THEN
            BEGIN
                SELECT id_cliente INTO v_cliente FROM clientes WHERE documento = '0000000000';
            EXCEPTION
                WHEN NO_DATA_FOUND THEN
                    RAISE_APPLICATION_ERROR(-20404, 'No existe el cliente Consumidor Final.');
            END;
        END IF;

        -- 3. Productos: se unen los repetidos y se bloquea cada fila en orden fijo
        FOR r IN (SELECT jt.id_producto, SUM(jt.cantidad) AS cantidad
                    FROM JSON_TABLE(p_items, '$[*]'
                           COLUMNS (id_producto NUMBER PATH '$.id_producto',
                                    cantidad    NUMBER PATH '$.cantidad')) jt
                   GROUP BY jt.id_producto
                   ORDER BY jt.id_producto) LOOP
            IF r.cantidad IS NULL OR r.cantidad <= 0 OR r.cantidad <> TRUNC(r.cantidad) THEN
                RAISE_APPLICATION_ERROR(-20002, 'La cantidad de cada producto debe ser un entero mayor a cero.');
            END IF;
            BEGIN
                SELECT * INTO v_prod FROM productos WHERE id_producto = r.id_producto FOR UPDATE;
            EXCEPTION
                WHEN NO_DATA_FOUND THEN
                    RAISE_APPLICATION_ERROR(-20404, 'No existe el producto con ID ' || r.id_producto || '.');
            END;
            IF v_prod.estado <> 'ACTIVO' THEN
                RAISE_APPLICATION_ERROR(-20003, 'El producto ' || v_prod.nombre || ' esta inactivo.');
            END IF;
            IF v_prod.stock < r.cantidad THEN
                RAISE_APPLICATION_ERROR(-20003, 'Stock insuficiente de ' || v_prod.nombre
                                        || ' (disponible: ' || v_prod.stock || ').');
            END IF;
            v_n := v_n + 1;
            v_lineas(v_n).id_producto := v_prod.id_producto;
            v_lineas(v_n).cantidad := r.cantidad;
            v_lineas(v_n).stock := v_prod.stock;
            v_lineas(v_n).precio := v_prod.precio_venta;
            v_sub := v_sub + v_prod.precio_venta * r.cantidad;
        END LOOP;

        IF v_n = 0 THEN
            RAISE_APPLICATION_ERROR(-20011, 'La venta no tiene productos.');
        END IF;

        -- 4. Totales (redondeo al centavo, igual que la pantalla)
        v_sub := ROUND(v_sub, 2);
        v_imp := ROUND(v_sub * c_iva_bp / 10000, 2);
        v_total := v_sub + v_imp;

        -- 5. Validacion del pago mixto
        IF p_metodo = 'MIXTO' THEN
            FOR r IN (SELECT jt.metodo, SUM(ROUND(jt.monto, 2)) AS monto
                        FROM JSON_TABLE(p_pagos, '$[*]'
                               COLUMNS (metodo VARCHAR2(20) PATH '$.metodo',
                                        monto  NUMBER       PATH '$.monto')) jt
                       GROUP BY jt.metodo) LOOP
                IF r.metodo IS NULL OR r.metodo NOT IN ('EFECTIVO', 'TARJETA', 'TRANSFERENCIA')
                   OR r.monto IS NULL OR r.monto <= 0 THEN
                    RAISE_APPLICATION_ERROR(-20002, 'Hay un pago invalido en el pago mixto.');
                END IF;
                v_n_metodos := v_n_metodos + 1;
                v_suma_pagos := v_suma_pagos + r.monto;
            END LOOP;
            IF v_n_metodos < 2 THEN
                RAISE_APPLICATION_ERROR(-20012, 'El pago mixto necesita al menos dos formas de pago.');
            END IF;
            IF v_suma_pagos <> v_total THEN
                RAISE_APPLICATION_ERROR(-20012, 'Los pagos (' || v_suma_pagos
                                        || ') no suman el total de la venta (' || v_total || ').');
            END IF;
        END IF;

        -- 6. Venta, detalle, descuento de inventario y movimientos
        INSERT INTO ventas (id_cliente, id_usuario, id_caja, subtotal, impuestos, total, metodo_pago)
        VALUES (v_cliente, p_id_usuario, v_caja, v_sub, v_imp, v_total, p_metodo)
        RETURNING id_venta INTO v_id_venta;

        FOR i IN 1 .. v_n LOOP
            INSERT INTO detalle_venta (id_venta, id_producto, cantidad, precio_unitario, subtotal)
            VALUES (v_id_venta, v_lineas(i).id_producto, v_lineas(i).cantidad, v_lineas(i).precio,
                    v_lineas(i).precio * v_lineas(i).cantidad);

            UPDATE productos SET stock = stock - v_lineas(i).cantidad
             WHERE id_producto = v_lineas(i).id_producto;

            INSERT INTO movimientos_inventario (id_producto, tipo, motivo, cantidad, stock_anterior,
                                                stock_resultante, id_usuario, id_venta, observacion)
            VALUES (v_lineas(i).id_producto, 'SALIDA', 'VENTA', v_lineas(i).cantidad, v_lineas(i).stock,
                    v_lineas(i).stock - v_lineas(i).cantidad, p_id_usuario, v_id_venta,
                    'Venta #' || v_id_venta);
        END LOOP;

        -- 7. Pagos
        IF p_metodo = 'MIXTO' THEN
            FOR r IN (SELECT jt.metodo, SUM(ROUND(jt.monto, 2)) AS monto
                        FROM JSON_TABLE(p_pagos, '$[*]'
                               COLUMNS (metodo VARCHAR2(20) PATH '$.metodo',
                                        monto  NUMBER       PATH '$.monto')) jt
                       GROUP BY jt.metodo) LOOP
                INSERT INTO pagos_venta (id_venta, metodo, monto) VALUES (v_id_venta, r.metodo, r.monto);
            END LOOP;
        ELSE
            INSERT INTO pagos_venta (id_venta, metodo, monto) VALUES (v_id_venta, p_metodo, v_total);
        END IF;

        -- 8. Factura y auditoria
        INSERT INTO facturas (numero_factura, id_venta, subtotal, impuestos, total)
        VALUES ('FAC-' || LPAD(seq_numero_factura.NEXTVAL, 6, '0'), v_id_venta, v_sub, v_imp, v_total)
        RETURNING id_factura INTO p_id_factura;

        pkg_auditoria.registrar(p_id_usuario, 'VENTA', 'VENTAS', v_id_venta,
                                'Venta #' || v_id_venta || ', total ' || v_total || ', ' || p_metodo);
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END sp_registrar_venta;

END pkg_ventas;
/

-- ---------------------------------------------------------------------
-- PKG_FACTURAS: consulta, detalle y anulacion (RF09)
-- ---------------------------------------------------------------------
CREATE OR REPLACE PACKAGE pkg_facturas AS
    -- p_solo_propias = 1: el cajero solo ve las facturas de sus ventas
    PROCEDURE sp_listar (p_id_usuario    IN NUMBER,
                         p_solo_propias  IN NUMBER,
                         p_desde         IN VARCHAR2 DEFAULT NULL,
                         p_hasta         IN VARCHAR2 DEFAULT NULL,
                         p_numero        IN VARCHAR2 DEFAULT NULL,
                         p_cliente       IN VARCHAR2 DEFAULT NULL,
                         p_cursor        OUT SYS_REFCURSOR);

    PROCEDURE sp_detalle (p_id_factura IN NUMBER,
                          p_cabecera   OUT SYS_REFCURSOR,
                          p_items      OUT SYS_REFCURSOR,
                          p_pagos      OUT SYS_REFCURSOR);

    PROCEDURE sp_anular (p_id_usuario IN NUMBER,
                         p_id_factura IN NUMBER,
                         p_motivo     IN VARCHAR2);
END pkg_facturas;
/

CREATE OR REPLACE PACKAGE BODY pkg_facturas AS

    PROCEDURE sp_listar (p_id_usuario    IN NUMBER,
                         p_solo_propias  IN NUMBER,
                         p_desde         IN VARCHAR2 DEFAULT NULL,
                         p_hasta         IN VARCHAR2 DEFAULT NULL,
                         p_numero        IN VARCHAR2 DEFAULT NULL,
                         p_cliente       IN VARCHAR2 DEFAULT NULL,
                         p_cursor        OUT SYS_REFCURSOR) IS
    BEGIN
        OPEN p_cursor FOR
            SELECT f.id_factura, f.numero_factura, f.fecha_emision, c.nombre AS cliente,
                   u.nombre AS cajero, f.total, f.estado, v.metodo_pago
              FROM facturas f
              JOIN ventas v ON v.id_venta = f.id_venta
              JOIN clientes c ON c.id_cliente = v.id_cliente
              JOIN usuarios u ON u.id_usuario = v.id_usuario
             WHERE (p_desde IS NULL OR TRUNC(f.fecha_emision) >= TO_DATE(p_desde, 'YYYY-MM-DD'))
               AND (p_hasta IS NULL OR TRUNC(f.fecha_emision) <= TO_DATE(p_hasta, 'YYYY-MM-DD'))
               AND (p_numero IS NULL OR UPPER(f.numero_factura) LIKE '%' || UPPER(p_numero) || '%')
               AND (p_cliente IS NULL
                    OR UPPER(c.nombre) LIKE '%' || UPPER(p_cliente) || '%'
                    OR UPPER(c.documento) LIKE '%' || UPPER(p_cliente) || '%')
               AND (p_solo_propias = 0 OR v.id_usuario = p_id_usuario)
             ORDER BY f.fecha_emision DESC
             FETCH FIRST 200 ROWS ONLY;
    END sp_listar;

    PROCEDURE sp_detalle (p_id_factura IN NUMBER,
                          p_cabecera   OUT SYS_REFCURSOR,
                          p_items      OUT SYS_REFCURSOR,
                          p_pagos      OUT SYS_REFCURSOR) IS
    BEGIN
        OPEN p_cabecera FOR
            SELECT f.id_factura, f.numero_factura, f.fecha_emision, f.subtotal, f.impuestos, f.total,
                   f.estado, f.fecha_anulacion, f.motivo_anulacion, v.id_venta, v.metodo_pago,
                   c.nombre AS cliente, c.documento AS cliente_documento, u.nombre AS cajero,
                   v.id_usuario AS id_cajero
              FROM facturas f
              JOIN ventas v ON v.id_venta = f.id_venta
              JOIN clientes c ON c.id_cliente = v.id_cliente
              JOIN usuarios u ON u.id_usuario = v.id_usuario
             WHERE f.id_factura = p_id_factura;

        OPEN p_items FOR
            SELECT p.codigo_producto AS codigo, p.nombre, d.cantidad, d.precio_unitario, d.subtotal
              FROM detalle_venta d
              JOIN productos p ON p.id_producto = d.id_producto
             WHERE d.id_venta = (SELECT id_venta FROM facturas WHERE id_factura = p_id_factura)
             ORDER BY d.id_detalle;

        OPEN p_pagos FOR
            SELECT metodo, monto
              FROM pagos_venta
             WHERE id_venta = (SELECT id_venta FROM facturas WHERE id_factura = p_id_factura)
             ORDER BY id_pago;
    END sp_detalle;

    PROCEDURE sp_anular (p_id_usuario IN NUMBER,
                         p_id_factura IN NUMBER,
                         p_motivo     IN VARCHAR2) IS
        v_numero facturas.numero_factura%TYPE;
        v_estado facturas.estado%TYPE;
        v_venta  facturas.id_venta%TYPE;
        v_stock  productos.stock%TYPE;
    BEGIN
        IF p_motivo IS NULL OR LENGTH(TRIM(p_motivo)) < 3 THEN
            RAISE_APPLICATION_ERROR(-20001, 'El motivo de la anulacion es obligatorio.');
        END IF;
        BEGIN
            SELECT numero_factura, estado, id_venta
              INTO v_numero, v_estado, v_venta
              FROM facturas
             WHERE id_factura = p_id_factura
               FOR UPDATE;
        EXCEPTION
            WHEN NO_DATA_FOUND THEN
                RAISE_APPLICATION_ERROR(-20404, 'No existe una factura con ID ' || p_id_factura || '.');
        END;
        IF v_estado = 'ANULADA' THEN
            RAISE_APPLICATION_ERROR(-20003, 'La factura ya esta anulada.');
        END IF;

        -- Se devuelve el stock con una entrada por devolucion
        FOR it IN (SELECT id_producto, cantidad
                     FROM detalle_venta
                    WHERE id_venta = v_venta
                    ORDER BY id_producto) LOOP
            SELECT stock INTO v_stock FROM productos WHERE id_producto = it.id_producto FOR UPDATE;
            UPDATE productos SET stock = stock + it.cantidad WHERE id_producto = it.id_producto;
            INSERT INTO movimientos_inventario (id_producto, tipo, motivo, cantidad, stock_anterior,
                                                stock_resultante, id_usuario, observacion)
            VALUES (it.id_producto, 'ENTRADA', 'DEVOLUCION', it.cantidad, v_stock,
                    v_stock + it.cantidad, p_id_usuario, 'Anulacion ' || v_numero);
        END LOOP;

        UPDATE ventas SET estado = 'ANULADA' WHERE id_venta = v_venta;
        UPDATE facturas
           SET estado = 'ANULADA', fecha_anulacion = SYSTIMESTAMP, id_usuario_anula = p_id_usuario,
               motivo_anulacion = TRIM(p_motivo)
         WHERE id_factura = p_id_factura;

        pkg_auditoria.registrar(p_id_usuario, 'ANULACION', 'FACTURAS', p_id_factura,
                                'Anulada ' || v_numero || ': ' || TRIM(p_motivo));
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END sp_anular;

END pkg_facturas;
/

-- ---------------------------------------------------------------------
-- PKG_REPORTES: reportes de ventas, inventario y financieros (RF13-RF15)
-- Tipos: ventas_diarias, ventas_mensuales, ventas_producto, ventas_cliente,
--        ventas_cajero, inv_actual, inv_bajo, inv_mas_vendidos,
--        inv_menos_vendidos, fin_ingresos_diarios, fin_ingresos_mensuales,
--        fin_ganancias_producto
-- Fechas en formato AAAA-MM-DD (se ignoran en los reportes sin fechas).
-- ---------------------------------------------------------------------
CREATE OR REPLACE PACKAGE pkg_reportes AS
    PROCEDURE sp_reporte (p_tipo   IN VARCHAR2,
                          p_desde  IN VARCHAR2,
                          p_hasta  IN VARCHAR2,
                          p_cursor OUT SYS_REFCURSOR);
END pkg_reportes;
/

CREATE OR REPLACE PACKAGE BODY pkg_reportes AS

    PROCEDURE sp_reporte (p_tipo   IN VARCHAR2,
                          p_desde  IN VARCHAR2,
                          p_hasta  IN VARCHAR2,
                          p_cursor OUT SYS_REFCURSOR) IS
        v_d1 DATE := TO_DATE(p_desde, 'YYYY-MM-DD');
        v_d2 DATE := TO_DATE(p_hasta, 'YYYY-MM-DD');
    BEGIN
        IF p_tipo IN ('ventas_diarias', 'fin_ingresos_diarios') THEN
            OPEN p_cursor FOR
                SELECT TO_CHAR(TRUNC(v.fecha), 'YYYY-MM-DD') AS dia, COUNT(*) AS facturas, SUM(v.total) AS total
                  FROM ventas v
                 WHERE v.estado = 'COMPLETADA' AND TRUNC(v.fecha) BETWEEN v_d1 AND v_d2
                 GROUP BY TRUNC(v.fecha)
                 ORDER BY TRUNC(v.fecha);

        ELSIF p_tipo IN ('ventas_mensuales', 'fin_ingresos_mensuales') THEN
            OPEN p_cursor FOR
                SELECT TO_CHAR(v.fecha, 'YYYY-MM') AS mes, COUNT(*) AS facturas, SUM(v.total) AS total
                  FROM ventas v
                 WHERE v.estado = 'COMPLETADA' AND TRUNC(v.fecha) BETWEEN v_d1 AND v_d2
                 GROUP BY TO_CHAR(v.fecha, 'YYYY-MM')
                 ORDER BY 1;

        ELSIF p_tipo = 'ventas_producto' THEN
            OPEN p_cursor FOR
                SELECT p.codigo_producto AS codigo, p.nombre AS producto, SUM(d.cantidad) AS unidades,
                       SUM(d.subtotal) AS total
                  FROM detalle_venta d
                  JOIN ventas v ON v.id_venta = d.id_venta
                  JOIN productos p ON p.id_producto = d.id_producto
                 WHERE v.estado = 'COMPLETADA' AND TRUNC(v.fecha) BETWEEN v_d1 AND v_d2
                 GROUP BY p.codigo_producto, p.nombre
                 ORDER BY total DESC;

        ELSIF p_tipo = 'ventas_cliente' THEN
            OPEN p_cursor FOR
                SELECT c.nombre AS cliente, c.documento, COUNT(*) AS compras, SUM(v.total) AS total
                  FROM ventas v
                  JOIN clientes c ON c.id_cliente = v.id_cliente
                 WHERE v.estado = 'COMPLETADA' AND TRUNC(v.fecha) BETWEEN v_d1 AND v_d2
                 GROUP BY c.nombre, c.documento
                 ORDER BY total DESC;

        ELSIF p_tipo = 'ventas_cajero' THEN
            OPEN p_cursor FOR
                SELECT u.nombre AS cajero, COUNT(*) AS ventas, SUM(v.total) AS total
                  FROM ventas v
                  JOIN usuarios u ON u.id_usuario = v.id_usuario
                 WHERE v.estado = 'COMPLETADA' AND TRUNC(v.fecha) BETWEEN v_d1 AND v_d2
                 GROUP BY u.nombre
                 ORDER BY total DESC;

        ELSIF p_tipo = 'inv_actual' THEN
            OPEN p_cursor FOR
                SELECT codigo_producto AS codigo, nombre AS producto, stock, stock_minimo AS minimo,
                       precio_compra * stock AS valor_costo
                  FROM productos
                 WHERE estado = 'ACTIVO'
                 ORDER BY nombre;

        ELSIF p_tipo = 'inv_bajo' THEN
            OPEN p_cursor FOR
                SELECT codigo_producto AS codigo, nombre AS producto, stock, stock_minimo AS minimo
                  FROM productos
                 WHERE estado = 'ACTIVO' AND stock <= stock_minimo
                 ORDER BY stock, nombre;

        ELSIF p_tipo = 'inv_mas_vendidos' THEN
            OPEN p_cursor FOR
                SELECT p.codigo_producto AS codigo, p.nombre AS producto, SUM(d.cantidad) AS unidades,
                       SUM(d.subtotal) AS total
                  FROM detalle_venta d
                  JOIN ventas v ON v.id_venta = d.id_venta
                  JOIN productos p ON p.id_producto = d.id_producto
                 WHERE v.estado = 'COMPLETADA' AND TRUNC(v.fecha) BETWEEN v_d1 AND v_d2
                 GROUP BY p.codigo_producto, p.nombre
                 ORDER BY unidades DESC
                 FETCH FIRST 10 ROWS ONLY;

        ELSIF p_tipo = 'inv_menos_vendidos' THEN
            OPEN p_cursor FOR
                SELECT p.codigo_producto AS codigo, p.nombre AS producto,
                       NVL(SUM(CASE WHEN v.id_venta IS NOT NULL THEN d.cantidad END), 0) AS unidades
                  FROM productos p
                  LEFT JOIN detalle_venta d ON d.id_producto = p.id_producto
                  LEFT JOIN ventas v ON v.id_venta = d.id_venta AND v.estado = 'COMPLETADA'
                                    AND TRUNC(v.fecha) BETWEEN v_d1 AND v_d2
                 WHERE p.estado = 'ACTIVO'
                 GROUP BY p.codigo_producto, p.nombre
                 ORDER BY unidades ASC, p.nombre
                 FETCH FIRST 10 ROWS ONLY;

        ELSIF p_tipo = 'fin_ganancias_producto' THEN
            OPEN p_cursor FOR
                SELECT p.nombre AS producto, SUM(d.subtotal) AS ingresos,
                       SUM(d.cantidad * p.precio_compra) AS costo,
                       SUM(d.subtotal - d.cantidad * p.precio_compra) AS ganancia
                  FROM detalle_venta d
                  JOIN ventas v ON v.id_venta = d.id_venta
                  JOIN productos p ON p.id_producto = d.id_producto
                 WHERE v.estado = 'COMPLETADA' AND TRUNC(v.fecha) BETWEEN v_d1 AND v_d2
                 GROUP BY p.nombre
                 ORDER BY ganancia DESC;

        ELSE
            RAISE_APPLICATION_ERROR(-20404, 'No existe el reporte ' || p_tipo || '.');
        END IF;
    END sp_reporte;

END pkg_reportes;
/

-- ---------------------------------------------------------------------
-- PKG_DASHBOARD: datos del panel principal (RF06)
-- ---------------------------------------------------------------------
CREATE OR REPLACE PACKAGE pkg_dashboard AS
    -- p_solo_propias = 1: el cajero ve solo sus propias ventas
    PROCEDURE sp_resumen (p_id_usuario   IN NUMBER,
                          p_solo_propias IN NUMBER,
                          p_hoy          OUT SYS_REFCURSOR,
                          p_bajo_stock   OUT SYS_REFCURSOR,
                          p_semana       OUT SYS_REFCURSOR,
                          p_ultimas      OUT SYS_REFCURSOR,
                          p_caja         OUT SYS_REFCURSOR);
END pkg_dashboard;
/

CREATE OR REPLACE PACKAGE BODY pkg_dashboard AS

    PROCEDURE sp_resumen (p_id_usuario   IN NUMBER,
                          p_solo_propias IN NUMBER,
                          p_hoy          OUT SYS_REFCURSOR,
                          p_bajo_stock   OUT SYS_REFCURSOR,
                          p_semana       OUT SYS_REFCURSOR,
                          p_ultimas      OUT SYS_REFCURSOR,
                          p_caja         OUT SYS_REFCURSOR) IS
    BEGIN
        OPEN p_hoy FOR
            SELECT NVL(SUM(v.total), 0) AS total, COUNT(*) AS facturas
              FROM ventas v
             WHERE v.estado = 'COMPLETADA'
               AND TRUNC(v.fecha) = TRUNC(SYSDATE)
               AND (p_solo_propias = 0 OR v.id_usuario = p_id_usuario);

        OPEN p_bajo_stock FOR
            SELECT id_producto, codigo_producto, nombre, stock, stock_minimo
              FROM productos
             WHERE estado = 'ACTIVO' AND stock <= stock_minimo
             ORDER BY stock, nombre;

        OPEN p_semana FOR
            SELECT TO_CHAR(d.dia, 'YYYY-MM-DD') AS dia, NVL(SUM(v.total), 0) AS total
              FROM (SELECT TRUNC(SYSDATE) - LEVEL + 1 AS dia FROM dual CONNECT BY LEVEL <= 7) d
              LEFT JOIN ventas v ON TRUNC(v.fecha) = d.dia AND v.estado = 'COMPLETADA'
                                AND (p_solo_propias = 0 OR v.id_usuario = p_id_usuario)
             GROUP BY d.dia
             ORDER BY d.dia;

        OPEN p_ultimas FOR
            SELECT f.id_factura, f.numero_factura, f.fecha_emision, c.nombre AS cliente, f.total,
                   v.metodo_pago, f.estado
              FROM facturas f
              JOIN ventas v ON v.id_venta = f.id_venta
              JOIN clientes c ON c.id_cliente = v.id_cliente
             WHERE (p_solo_propias = 0 OR v.id_usuario = p_id_usuario)
             ORDER BY f.fecha_emision DESC
             FETCH FIRST 5 ROWS ONLY;

        OPEN p_caja FOR
            SELECT id_caja, monto_inicial, fecha_apertura
              FROM cajas
             WHERE id_usuario = p_id_usuario AND estado = 'ABIERTA';
    END sp_resumen;

END pkg_dashboard;
/

-- ---------------------------------------------------------------------
-- VERIFICACION: todos los paquetes deben quedar en STATUS = VALID
-- ---------------------------------------------------------------------
SELECT object_name, object_type, status
  FROM user_objects
 WHERE object_type IN ('PACKAGE', 'PACKAGE BODY')
 ORDER BY object_name, object_type;

-- Si algun objeto sale INVALID, este comando muestra el error de compilacion:
SELECT name, type, line, position, text
  FROM user_errors
 ORDER BY name, type, sequence;
