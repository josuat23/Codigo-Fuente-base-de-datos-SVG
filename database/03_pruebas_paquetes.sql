
SET SERVEROUTPUT ON;

-- 0. Paquetes compilados: todos deben decir VALID
SELECT object_name, object_type, status
  FROM user_objects
 WHERE object_type IN ('PACKAGE', 'PACKAGE BODY')
 ORDER BY object_name, object_type;

-- 1. Productos: insertar, actualizar, listar, error de validacion y desactivar
DECLARE
    v_admin NUMBER;
    v_id    NUMBER;
    v_cur   SYS_REFCURSOR;
BEGIN
    SELECT id_usuario INTO v_admin FROM usuarios WHERE usuario = 'admin';
    pkg_productos.sp_insertar(v_admin, 'TEST-001', 'Producto de prueba', 'Creado por el script de pruebas',
                              2000, 3200, 5, 1, 'ACTIVO', v_id);
    DBMS_OUTPUT.PUT_LINE('1.1 Producto creado con ID ' || v_id);

    pkg_productos.sp_actualizar(v_admin, v_id, 'TEST-001', 'Producto de prueba', 'Descripcion editada',
                                2000, 3500, 5, 1, 'ACTIVO');
    DBMS_OUTPUT.PUT_LINE('1.2 Producto actualizado (precio de venta 3500)');

    pkg_productos.sp_listar('TEST', NULL, v_cur);
    DBMS_SQL.RETURN_RESULT(v_cur);

    BEGIN
        pkg_productos.sp_actualizar(v_admin, v_id, 'TEST-001', 'Producto de prueba', NULL, 2000, 1500, 5, 1, 'ACTIVO');
    EXCEPTION
        WHEN OTHERS THEN DBMS_OUTPUT.PUT_LINE('1.3 Error esperado: ' || SQLERRM);
    END;
END;
/

-- 2. Inventario: entrada, salida y error por stock negativo
DECLARE
    v_admin NUMBER;
    v_prod  NUMBER;
    v_stock NUMBER;
BEGIN
    SELECT id_usuario INTO v_admin FROM usuarios WHERE usuario = 'admin';
    SELECT id_producto INTO v_prod FROM productos WHERE codigo_producto = 'TEST-001';
    pkg_inventario.sp_registrar_movimiento(v_admin, v_prod, 'ENTRADA', 'COMPRA', 20, 'Compra de prueba', v_stock);
    DBMS_OUTPUT.PUT_LINE('2.1 Entrada de 20 und. Stock resultante: ' || v_stock);
    pkg_inventario.sp_registrar_movimiento(v_admin, v_prod, 'SALIDA', 'PERDIDA', 2, 'Perdida de prueba', v_stock);
    DBMS_OUTPUT.PUT_LINE('2.2 Salida de 2 und. Stock resultante: ' || v_stock);
    BEGIN
        pkg_inventario.sp_registrar_movimiento(v_admin, v_prod, 'SALIDA', 'PERDIDA', 500, NULL, v_stock);
    EXCEPTION
        WHEN OTHERS THEN DBMS_OUTPUT.PUT_LINE('2.3 Error esperado: ' || SQLERRM);
    END;
END;
/

-- 3. Caja y ventas: abrir caja, vender, anular y cerrar
DECLARE
    v_admin   NUMBER;
    v_prod    NUMBER;
    v_caja    NUMBER;
    v_factura NUMBER;
    v_cur     SYS_REFCURSOR;
BEGIN
    SELECT id_usuario INTO v_admin FROM usuarios WHERE usuario = 'admin';
    SELECT id_producto INTO v_prod FROM productos WHERE codigo_producto = 'TEST-001';

    BEGIN
        pkg_ventas.sp_registrar_venta(v_admin, NULL, 'EFECTIVO',
                                      '[{"id_producto":' || v_prod || ',"cantidad":1}]', NULL, v_factura);
    EXCEPTION
        WHEN OTHERS THEN DBMS_OUTPUT.PUT_LINE('3.1 Error esperado (sin caja): ' || SQLERRM);
    END;

    pkg_caja.sp_abrir(v_admin, 100000, v_caja);
    DBMS_OUTPUT.PUT_LINE('3.2 Caja abierta con ID ' || v_caja);

    pkg_ventas.sp_registrar_venta(v_admin, NULL, 'EFECTIVO',
                                  '[{"id_producto":' || v_prod || ',"cantidad":2}]', NULL, v_factura);
    DBMS_OUTPUT.PUT_LINE('3.3 Venta registrada. ID de factura: ' || v_factura);

    BEGIN
        pkg_ventas.sp_registrar_venta(v_admin, NULL, 'EFECTIVO',
                                      '[{"id_producto":' || v_prod || ',"cantidad":9999}]', NULL, v_factura);
    EXCEPTION
        WHEN OTHERS THEN DBMS_OUTPUT.PUT_LINE('3.4 Error esperado (stock): ' || SQLERRM);
    END;

    pkg_caja.sp_actual(v_admin, v_cur);
    DBMS_SQL.RETURN_RESULT(v_cur);

    pkg_facturas.sp_anular(v_admin, v_factura, 'Anulacion de prueba');
    DBMS_OUTPUT.PUT_LINE('3.5 Factura anulada y stock devuelto');

    pkg_caja.sp_cerrar(v_admin, 100000, v_cur);
    DBMS_SQL.RETURN_RESULT(v_cur);
    DBMS_OUTPUT.PUT_LINE('3.6 Caja cerrada');
END;
/

-- 4. Login (usa el usuario admin / Admin123*) y limpieza del producto de prueba
DECLARE
    v_admin NUMBER;
    v_cur   SYS_REFCURSOR;
BEGIN
    pkg_auth.sp_login('admin', 'Admin123*', v_cur);
    DBMS_SQL.RETURN_RESULT(v_cur);
    BEGIN
        pkg_auth.sp_login('admin', 'clave-incorrecta', v_cur);
    EXCEPTION
        WHEN OTHERS THEN DBMS_OUTPUT.PUT_LINE('4.1 Error esperado: ' || SQLERRM);
    END;
    SELECT id_usuario INTO v_admin FROM usuarios WHERE usuario = 'admin';
    pkg_productos.sp_desactivar(v_admin, (SELECT id_producto FROM productos WHERE codigo_producto = 'TEST-001'));
    DBMS_OUTPUT.PUT_LINE('4.2 Producto de prueba desactivado');
END;
/

-- 5. Auditoria: debe mostrar los eventos de las pruebas
SELECT evento, tabla_afectada, descripcion, fecha FROM auditoria ORDER BY id_auditoria DESC FETCH FIRST 15 ROWS ONLY;
