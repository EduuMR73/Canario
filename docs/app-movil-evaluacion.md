# Evaluación de AWS Amplify y Firebase para la app móvil

Este documento se escribe y se sube **antes** de abrir ninguna cuenta y de probar nada. Fija qué se va a medir y qué decide cada resultado, para que no se puedan ajustar después. Los resultados se añadirán al final, en un commit posterior.

Estado el 31/12/2026: sin cuenta, sin despliegue y sin resultados.

## Para qué se usarían

La app del personal ya tiene su servidor: la API de Canario. Lo único que aportan estos servicios es **entregar el APK de desarrollo a un probador**. No alojan la SPA, no autentican al personal y la app no los llama. Las denuncias no salen del servidor de Canario.

Los avisos push quedan fuera: añaden un SDK, un identificador del dispositivo y un tercero que sabe cuándo hay actividad en el canal.

## Orden

Primero AWS Amplify. Si no cumple, Firebase App Distribution. Se prueban con los mismos criterios.

AWS tiene hoy dos productos con ese nombre. Se prueba primero **Amplify Hosting**, el clásico, que admite subir un .zip y protegerlo con usuario y contraseña. El Amplify nuevo exige IAM Identity Center para restringir el acceso, y solo se prueba si la consola no ofrece el clásico.

## La cuenta de AWS

- El autor ya tuvo una cuenta de AWS, cerrada definitivamente en noviembre de 2026. El plan gratuito es solo para clientes nuevos, así que la prueba se hace con una cuenta de pago. No se abre otra cuenta gratuita con otro correo, porque esquivaría esa condición.
- **Cambio de regla, declarado:** la primera versión del plan pasaba a Firebase si AWS pedía una tarjeta. Se cambió el 31/12/2026, antes de abrir la cuenta y sin ningún resultado.
- Alta con usuario raíz ("advanced"), región eu-west-1 (Irlanda), MFA en la raíz y sin claves de acceso.
- Se trabaja con un usuario aparte, con MFA, sin claves y con permiso solo sobre Amplify. El riesgo caro de una cuenta de pago es que la roben para gastar, no las descargas del APK.
- Dos presupuestos con aviso por correo: gasto cero y 1 USD al mes. **Avisan, no cortan el gasto**: ante un aviso, se borra la app.

## Criterios

Un solo NO en un criterio eliminatorio descarta el servicio.

| # | Criterio | ¿Eliminatorio? |
|---|---|---|
| E1 | Ninguna denuncia, sesión, cuenta ni secreto de Canario entra en el servicio | Sí |
| E2 | No obliga a usar Cognito ni Firebase Auth para el personal | Sí |
| E3 | Sin SDK en el APK ni permisos nuevos | Sí |
| E4 | El APK no queda accesible en público | Sí |
| E5 | Cuenta sin cargo posible, o presupuesto con alerta, y MFA en la raíz | Sí |
| E6 | Se borra todo en una fecha escrita, con evidencia | Sí |
| P1 | Entrega un APK y lo instala sin alojar una web | Puntúa |
| P2 | Región de la UE | Puntúa |
| P3 | Fricciones, anotadas con fecha y hora | Puntúa |

## Qué cuenta como SÍ en Amplify

Cada prueba lleva su control positivo. Si el control falla, el resultado es `SIN CONCLUSION`, nunca SÍ.

| # | SÍ, literal | Control positivo |
|---|---|---|
| E1 | El .zip publicado solo tiene `index.html` y `app-demo.apk`, y en el APK no hay correos, claves privadas ni tokens | La misma búsqueda encuentra un correo puesto a propósito en una copia |
| E2 | El personal entra igual que antes, y no se creó Cognito ni ningún backend | La lista de apps de Amplify muestra la de la prueba |
| E3 | Los permisos son `INTERNET` y `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`, nada más; ninguna aparición de `amplify`, `amazonaws` ni `firebase`; el mismo sha256 antes y después | La misma búsqueda encuentra `localhost:8443` |
| E4 | Sin contraseña, la dirección responde con un rechazo y no da ni la marca de la página ni un fichero con el sha256 del APK, en ninguna dirección de despliegue | La misma dirección, con contraseña, responde 200 y da el sha256 exacto |
| E5 | El destinatario de los avisos figura como "Active" antes de desplegar; la raíz pide el segundo factor al volver a entrar; el gasto, sin créditos ni impuestos, queda por debajo de 1 USD, leído en la facturación 72 horas después de borrar la app | La facturación muestra uso de Amplify mayor que cero |
| E6 | La app no está en la lista, su dirección no da la marca ni el APK aun con contraseña, y el usuario de trabajo y lo demás que se creó están borrados | Minutos antes, con contraseña, sí los daba, y otra web responde en ese momento |
| P1 | El APK se entrega y se instala; "sin alojar una web" es NO en Amplify por definición | La app abre en el emulador |
| P2 | La región anotada es de la UE. El contenido se sirve por una CDN global: no se afirma que solo esté en la UE | Captura de la región |
| P3 | Número de fricciones y minutos perdidos | Registro con hora |

Precisiones:

- **E4.** Un 404, un 429, un error 5xx o la falta de red no prueban que esté cerrado: son `SIN CONCLUSION`. Se espera un 401; el código que dé la página de prueba al cerrarla queda fijado para el resto.
- **E4.** Antes de subir el APK se prueba lo mismo con un binario inocuo de la misma extensión: abierto sin protección, cerrado sin contraseña y abierto con ella. Se sube una segunda versión con otra marca, para comprobar que la protección sobrevive a un despliegue nuevo. El APK no se sube hasta que todo eso pasa.
- **E5.** La retención que haga AWS para verificar la tarjeta no cuenta como gasto. Los avisos se dan por configurados y verificados, no por probados: con este gasto no llegarán a dispararse. La factura de enero sale en febrero; si llega a 1 USD, se corrige la conclusión.
- **E6.** El cierre de la cuenta se declara pendiente, con su fecha.

## Regla de decisión

> Amplify vale si E1 a E6 son SÍ con su control. Se pasa a Firebase:
>
> - si uno de ellos es NO;
> - si AWS no deja abrir la cuenta, o no la activa en 48 horas desde el alta;
> - si exige contratar un plan de cuota mensual;
> - si el gasto llega a 1 USD;
> - si a las 3 horas de trabajo E4 sigue sin resultado;
> - si el 06/01/2027 a las 20:00 E4 sigue sin resultado;
> - si algún criterio eliminatorio queda "no demostrado".
>
> Las 3 horas cuentan desde el primer acceso a la consola e incluyen el Amplify nuevo, que tiene 45 minutos como máximo. El Amplify nuevo solo se prueba si la consola no ofrece el clásico, nunca después de un NO.
>
> Una comprobación previa que falle se corrige y se repite una vez. Un `SIN CONCLUSION` se repite una vez. El segundo fallo cuenta como "no demostrado".
>
> P1 a P3 no descartan: se publican. La conclusión es provisional hasta cumplir E6, y dice qué variante se probó y si falló el producto, la cuenta o el tiempo.

Si se llega a Firebase, se aplican los mismos criterios. Su tabla de "qué cuenta como SÍ" se sube antes de probarlo, igual que esta.

## Fechas

| Fecha | Qué |
|---|---|
| Del 01/01 al 04/01/2027 | Se abre la cuenta |
| 06/01/2027, 20:00 | Límite para pasar a Firebase |
| 08/01/2027 | La app está borrada de AWS, como tarde |
| 11/01/2027 | Se lee el gasto |
| Del 14/01 al 31/01/2027 | Se cierra la cuenta |
| Febrero de 2027 | Se añade la factura de enero |

## Lo que esta prueba no demuestra

- Se prueba **el canal de reparto**, no el APK de la entrega, que puede ser otro. Se publicará el sha256 de los dos.
- El sha256 se publica también en este repositorio: quien robase la cuenta de AWS podría cambiar a la vez el APK y la huella de la página.
- La dirección del sitio no se publica hasta haberlo borrado.

## Resultados

Sin resultados todavía.
