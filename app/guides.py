# ruff: noqa: E501  (textos para leer: se entienden mejor en una sola línea)
"""Guías de seguridad web en palabras simples. Cada una responde una pregunta que la gente busca de verdad."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Section:
    title: str
    text: str = ""
    points: tuple[str, ...] = ()


@dataclass(frozen=True)
class Guide:
    slug: str
    title: str  # para el buscador
    heading: str
    description: str
    intro: str
    icon: str
    sections: tuple[Section, ...]


GUIDES = (
    Guide(
        slug="saber-si-mi-pagina-web-es-segura",
        title="Cómo saber si mi página web es segura (gratis)",
        heading="Cómo saber si tu página web es segura",
        description="Revisa gratis si tu página web es segura: qué mirar, qué significa cada señal y qué arreglar primero, sin ser experto.",
        intro="El candado del navegador no basta: solo dice que la conexión va cifrada. Esto es lo que conviene revisar en tu propia página.",
        icon="search",
        sections=(
            Section(
                "Lo que puedes revisar tú en 5 minutos",
                points=(
                    "Escribe tu dirección con http:// al inicio. Debe cambiar sola a https://.",
                    "Toca el candado o el icono junto a la dirección y mira cuándo vence el certificado.",
                    "Busca en Google site:tudominio.com. Si salen páginas que no creaste, puede haber una intrusión.",
                    "Entra al panel de tu página y revisa que no haya usuarios que no conozcas.",
                    "Confirma que tienes una copia de seguridad reciente y que sabes cómo restaurarla.",
                ),
            ),
            Section(
                "Lo que no se ve a simple vista",
                "Tu página le da instrucciones al navegador para proteger a tus visitantes. Si faltan, es más fácil que alguien robe "
                "sesiones, meta código ajeno o muestre tu página dentro de otra para engañar a la gente. Un análisis automático las "
                "revisa en segundos.",
            ),
            Section(
                "Qué arreglar primero",
                points=(
                    "Certificado vencido o página sin https: es lo más urgente.",
                    "Programas y complementos sin actualizar.",
                    "Contraseñas repetidas o cortas en el panel de administración.",
                    "Cabeceras de seguridad que faltan: suele ser un cambio pequeño en el servidor.",
                ),
            ),
        ),
    ),
    Guide(
        slug="hackearon-mi-pagina-web",
        title="Hackearon mi página web: qué hacer paso a paso",
        heading="Hackearon tu página web: qué hacer ahora",
        description="Qué hacer si hackearon tu página web: los primeros pasos en orden, cómo recuperarla y cómo evitar que vuelva a pasar.",
        intro="Respira y ve en orden. Borrar todo de inmediato puede quitarte las pistas que necesitas para cerrar la entrada.",
        icon="alert",
        sections=(
            Section(
                "Señales de que te hackearon",
                points=(
                    "El navegador o Google avisan que tu página es peligrosa.",
                    "Tu página manda a los visitantes a otro sitio.",
                    "Aparecen textos, anuncios o páginas que no pusiste.",
                    "Hay administradores nuevos o tu contraseña dejó de funcionar.",
                ),
            ),
            Section(
                "Los primeros pasos, en este orden",
                points=(
                    "Avisa a tu proveedor de hosting y pide que te ayuden a aislar la página.",
                    "Pon la página en mantenimiento para que nadie más se contagie o sea engañado.",
                    "Guarda una copia de cómo está ahora: sirve para investigar.",
                    "Desde un dispositivo limpio, cambia las contraseñas de hosting, panel, base de datos y correo.",
                    "Restaura una copia de seguridad anterior al ataque.",
                    "Actualiza todo y borra los usuarios y complementos que no reconozcas.",
                    "Si Google te marcó como peligroso, pide una revisión en Search Console, en Problemas de seguridad.",
                ),
            ),
            Section(
                "Si había datos de clientes",
                "Avísales con claridad qué pasó y qué deben cambiar, por ejemplo su contraseña. Si hubo pagos o datos sensibles, busca "
                "ayuda de un profesional en seguridad y de un abogado de tu país.",
            ),
            Section(
                "Para que no vuelva a pasar",
                points=(
                    "Activa la verificación en dos pasos.",
                    "Programa copias de seguridad automáticas fuera del mismo servidor.",
                    "Vigila tu página las 24 horas para enterarte antes que tus clientes si deja de responder.",
                ),
            ),
        ),
    ),
    Guide(
        slug="seguridad-web-guatemala",
        title="Seguridad web en Guatemala para negocios pequeños",
        heading="Seguridad web para negocios en Guatemala",
        description="Seguridad web en Guatemala: cómo proteger la página de tu negocio sin gastar de más, qué revisar y qué pedirle a tu proveedor.",
        intro="Muchos ataques son automáticos: un robot prueba miles de páginas sin mirar de quién son. Un negocio pequeño también está en la lista.",
        icon="shield-check",
        sections=(
            Section(
                "Qué puede perder tu negocio",
                points=(
                    "Ventas, mientras tu página está caída o marcada como peligrosa.",
                    "La confianza de clientes que ven algo raro en tu página.",
                    "Tu lugar en Google, que puede advertir a la gente antes de entrar.",
                ),
            ),
            Section(
                "Lo básico, sin gastar",
                points=(
                    "Usa https en toda la página. Muchos proveedores incluyen el certificado gratis.",
                    "Contraseñas largas y verificación en dos pasos para todo el que administre la página.",
                    "Actualiza tu tienda o tu WordPress cada semana.",
                    "Guarda copias de seguridad en otro lugar.",
                    "Haz un análisis gratis y guarda el resultado para comparar.",
                ),
            ),
            Section(
                "Qué preguntarle a quien te hizo la página",
                points=(
                    "¿A nombre de quién están el dominio y el hosting? Deberían estar a nombre de tu negocio.",
                    "¿Cada cuánto se hacen copias de seguridad y quién las puede restaurar?",
                    "¿Quién actualiza la página y qué pasa si se cae un domingo?",
                ),
            ),
        ),
    ),
    Guide(
        slug="seguridad-tienda-en-linea",
        title="Seguridad para tu tienda en línea: Shopify, Wix y WordPress",
        heading="Cómo proteger tu tienda en línea",
        description="Cómo proteger tu tienda en línea en Shopify, Wix o WordPress: qué cuida la plataforma, qué te toca a ti y qué revisar cada mes.",
        intro="Depende de dónde esté tu tienda. En unas plataformas el servidor lo cuidan ellos; en otras, te toca a ti.",
        icon="lock",
        sections=(
            Section(
                "Si usas Shopify o Wix",
                "La plataforma administra el servidor y sus actualizaciones. A ti te toca cuidar quién entra.",
                (
                    "Activa la verificación en dos pasos en todas las cuentas del equipo.",
                    "Quita a los empleados que ya no trabajan contigo.",
                    "Instala solo las aplicaciones que uses y borra las demás.",
                ),
            ),
            Section(
                "Si usas WordPress",
                "Tienes más libertad y también más trabajo.",
                (
                    "Actualiza WordPress, el tema y los complementos.",
                    "Borra lo que no uses: un complemento viejo puede ser una puerta abierta.",
                    "Limita los intentos de entrar al panel.",
                    "No instales temas ni complementos pirateados.",
                ),
            ),
            Section(
                "Cuida los pagos",
                points=(
                    "Cobra con un proveedor de pagos conocido y no guardes números de tarjeta.",
                    "Desconfía de correos que piden tu contraseña o cambiar tu cuenta de banco.",
                ),
            ),
        ),
    ),
)
BY_SLUG = {guide.slug: guide for guide in GUIDES}
