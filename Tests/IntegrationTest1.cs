using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Moq;
using System.Web;
using MyApp.Controllers;
using MyApp.Repositories;
using NUnit.Framework;
using NUnit.Framework.Legacy;

namespace Tests
{
    [TestFixture]
    public class SecurityTests
    {
        // Declaramos variables que serán usadas por múltiples tests dentro de esta clase.
        // Las hacemos privadas para esta clase.
        private FormController _controller; // Esta será la instancia de tu controlador que vamos a probar
        private Mock<IConfiguration> _mockConfiguration; // Este será el objeto "mock" para la configuración

        // [SetUp] es un atributo que marca un método que se ejecutará ANTES de CADA TEST.
        // Su propósito es preparar un estado limpio para cada test, previniendo la interferencia entre ellos.
        [SetUp]
        public void Setup()
        {
            // --- PARTE DE ARRANGE (Preparar) ---

            // 1. Mock IConfiguration (Configuración):
            // Creamos un objeto mock para la interfaz IConfiguration.
            // Nuestro FormController y UserRepository dependen de IConfiguration para obtener la cadena de conexión.
            // En un test unitario, NO queremos que se lea un archivo real (appsettings.json), así que lo "falsificamos".
            _mockConfiguration = new Mock<IConfiguration>();

            // Configuramos el mock de IConfiguration:
            // Cuando se le pida la sección "ConnectionStrings" y luego la clave "DefaultConnection",
            // debe devolver esta cadena de conexión de prueba ficticia.
            _mockConfiguration.Setup(c => c.GetSection("ConnectionStrings")["DefaultConnection"])
                              .Returns("Server=testserver;Database=YourTestDatabase;Uid=testuser;Pwd=testpass;");

            // 2. Inicializar el Controlador:
            // Creamos una nueva instancia de tu FormController para cada test.
            // Le pasamos el objeto mock de IConfiguration (_mockConfiguration.Object) como dependencia.
            _controller = new FormController(_mockConfiguration.Object);

            // 3. Limpiar ModelState:
            // El ModelState es donde ASP.NET Core guarda los errores de validación de la entrada.
            // Lo limpiamos antes de cada test para asegurar que cada test comienza con un estado de validación "limpio".
            _controller.ModelState.Clear();
        }

        // --- Pruebas de Inyección SQL ---

        // [Test] marca un método como una prueba unitaria.
        // [TestCase] proporciona diferentes conjuntos de parámetros de entrada para el mismo método de prueba.
        // NUnit ejecutará esta prueba múltiples veces, una vez por cada [TestCase].
        // (string input, bool expectedToContainHarmfulChars)
        [Test]
        [TestCase("admin'--", true)]                               // Intento básico de inyección (comentario SQL)
        [TestCase("admin'; DROP TABLE Users;--", true)]            // Intento de borrar una tabla
        [TestCase("admin' OR '1'='1", true)]                       // Condición siempre verdadera para bypass de login
        [TestCase("name'; EXEC sp_configure 'show advanced options', 1; RECONFIGURE;", true)] // Intento de ejecutar comandos del sistema
        [TestCase("validuser", false)]                             // Un nombre de usuario seguro
        [TestCase("user@domain.com", false)]                       // Un correo electrónico seguro
        [TestCase("", false)]                                      // Cadena vacía (no es inyección, aunque tu controlador la validará como requerida)
        [TestCase(null, false)]                                    // Valor nulo (tampoco es inyección)
        public void TestContainsHarmfulSqlCharacters_DetectsInjection(string? input, bool expectedToContainHarmfulChars)
        {
            // --- PARTE DE ARRANGE (Preparar) --- (ya hecho en Setup y en el [TestCase])

            // --- PARTE DE ACT (Actuar) ---
            // Accedemos a un método privado (`ContainsHarmfulSqlCharacters`) usando C# Reflection.
            // Necesitamos Reflection porque el método es privado y solo se puede llamar desde dentro de su propia clase.
            // (BindingFlags.NonPublic | BindingFlags.Instance) le dice a C# que busque métodos no públicos e de instancia.
            var method = typeof(FormController).GetMethod("ContainsHarmfulSqlCharacters", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);

            // Verificamos que el método existe. Si es nulo, algo anda mal en la estructura de tu código.
            ClassicAssert.IsNotNull(method, "ContainsHarmfulSqlCharacters method not found.");

            // Invocamos el método privado en nuestra instancia de _controller, pasándole el 'input'.
            // El resultado lo convertimos a `bool` porque sabemos que eso es lo que devuelve el método.
            bool result = (bool)method.Invoke(_controller, new object[] { input });

            // --- PARTE DE ASSERT (Verificar) ---
            // Comparamos el resultado real del método con el `expectedToContainHarmfulChars` que definimos en el [TestCase].
            // Si no son iguales, la prueba falla, indicando que el método de validación no está funcionando como se espera para esa entrada.
            ClassicAssert.AreEqual(expectedToContainHarmfulChars, result, $"Input: '{input}'");
        }

        [Test]
        public void Submit_WithSqlInjectionPayload_ShouldReturnBadRequest()
        {
            // --- PARTE DE ARRANGE (Preparar) ---
            // Definimos un nombre de usuario malicioso y un correo electrónico válido para este escenario.
            string maliciousUsername = "testuser'; DROP TABLE Users; --";
            string email = "test@example.com";

            // Mocking UserRepository (Simulación del Repositorio de Usuarios):
            // Creamos un mock para UserRepository.
            // MockBehavior.Loose: Significa que si algún método de este mock es llamado y no lo configuramos,
            // simplemente devolverá un valor por defecto (no lanzará un error). Esto es bueno aquí porque
            // *esperamos* que la validación impida que se llame al método AddUser.
            var mockUserRepository = new Mock<MyApp.Repositories.UserRepository>(MockBehavior.Loose, _mockConfiguration.Object);

            // Creamos una nueva instancia del controlador para esta prueba.
            var controllerWithMockRepo = new FormController(_mockConfiguration.Object);
            // Inyectamos el mock del repositorio en la instancia del controlador para esta prueba.
            // Hacemos esto porque _userRepository es un campo privado en FormController y así "sustituimos" el real por nuestro falso.
            var field = typeof(FormController).GetField("_userRepository", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
            field.SetValue(controllerWithMockRepo, mockUserRepository.Object);

            // --- PARTE DE ACT (Actuar) ---
            // Llamamos al método Submit de nuestro controlador de prueba con la entrada maliciosa.
            // Esperamos que el controlador devuelva un BadRequestObjectResult (que es una respuesta HTTP 400).
            var result = controllerWithMockRepo.Submit(maliciousUsername, email) as BadRequestObjectResult;

            // --- PARTE DE ASSERT (Verificar) ---
            // 1. Verificamos que el resultado es realmente un BadRequestObjectResult.
            ClassicAssert.IsNotNull(result, "Expected BadRequestObjectResult for malicious input.");
            // 2. Verificamos que el ModelState del controlador indica que la validación falló.
            ClassicAssert.IsFalse(controllerWithMockRepo.ModelState.IsValid, "Controller ModelState should be invalid because validation failed.");
            // 3. Verificamos que el mensaje de error específico por caracteres dañinos está presente en el ModelState.
            ClassicAssert.That(controllerWithMockRepo.ModelState["general"].Errors[0].ErrorMessage, Does.Contain("Input contains potentially harmful characters."));

            // 4. Verificación CRUCIAL:
            // Usamos mockUserRepository.Verify() para asegurar que el método AddUser del repositorio (el que interactuaría con la DB)
            // NUNCA fue llamado (`Times.Never`). Esto confirma que tu validación del controlador fue efectiva
            // y detuvo el intento de inyección SQL antes de que llegara a la base de datos.
            mockUserRepository.Verify(repo => repo.AddUser(
                It.IsAny<string>(),             // Espera cualquier string para Username
                It.IsAny<string>()             // Espera cualquier string para Ema
            ), Times.Never, "UserRepository.AddUser should not be called if input validation fails.");
        }


        // --- Pruebas de XSS (Cross-Site Scripting) ---

        // [Test] marca un método como una prueba unitaria.
        // [TestCase] proporciona diferentes conjuntos de parámetros de entrada para el mismo método de prueba.
        // NUnit ejecutará esta prueba múltiples veces, una vez por cada [TestCase].
        [Test]
        [TestCase("<script>alert('xss')</script>", "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;")] // Script básico
        [TestCase("<img src=x onerror=alert('xss')>", "&lt;img src=x onerror=alert(&#39;xss&#39;)&gt;")] // Inyección a través de un tag de imagen
        [TestCase("Hello <p>World</p>", "Hello &lt;p&gt;World&lt;/p&gt;")]     // Tags HTML normales (deben ser codificados para ser seguros en display)
        [TestCase("normal text", "normal text")]                           // Texto normal, no debe cambiar
        [TestCase("", "")]                                                 // Cadena vacía
        [TestCase(null, "")]                                               // Nulo (HttpUtility.HtmlEncode lo convierte a cadena vacía)
        public void TestHtmlEncoding_PreventsXSS(string? input, string expectedOutput)
        {
            // --- PARTE DE ACT (Actuar) ---
            // Llamamos directamente a la función de codificación HTML (HttpUtility.HtmlEncode)
            // Esta función es crucial para prevenir XSS al mostrar datos de usuario en una página web.
            string encodedOutput = HttpUtility.HtmlEncode(input);

            // --- PARTE DE ASSERT (Verificar) ---
            // Comprobamos que la salida codificada coincide con la salida esperada.
            // Esto asegura que los caracteres como '<', '>', '&', etc., se conviertan en entidades HTML seguras.
            ClassicAssert.AreEqual(expectedOutput, encodedOutput);
        }

        [Test]
        public void Submit_WithXssPayloadInUsername_ShouldReturnBadRequest()
        {
            // --- PARTE DE ARRANGE (Preparar) ---
            string xssUsername = "<script>alert('XSS_ATTACK');</script>"; // Nombre de usuario con intento de XSS
            string email = "test@example.com";

            // Mock UserRepository (igual que antes, esperamos que no se llame AddUser).
            var mockUserRepository = new Mock<MyApp.Repositories.UserRepository>(MockBehavior.Loose, _mockConfiguration.Object);

            var controllerWithMockRepo = new FormController(_mockConfiguration.Object);
            var field = typeof(FormController).GetField("_userRepository", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
            field.SetValue(controllerWithMockRepo, mockUserRepository.Object);

            // --- PARTE DE ACT (Actuar) ---
            // Llamamos al Submit del controlador.
            var result = controllerWithMockRepo.Submit(xssUsername, email) as BadRequestObjectResult;

            // --- PARTE DE ASSERT (Verificar) ---
            ClassicAssert.IsNotNull(result, "Expected BadRequestObjectResult for XSS payload.");
            ClassicAssert.IsFalse(controllerWithMockRepo.ModelState.IsValid, "Controller ModelState should be invalid.");
            // Verificamos que tu validación detecta los caracteres dañinos (tu regex para SQL también cubre script tags).
            Assert.That(controllerWithMockRepo.ModelState["general"].Errors[0].ErrorMessage, Does.Contain("Input contains potentially harmful characters."), "XSS payload should be caught by harmful character validation.");

            // Verificamos que AddUser NUNCA fue llamado.
            mockUserRepository.Verify(repo => repo.AddUser(
                It.IsAny<string>(),
                It.IsAny<string>()
            ), Times.Never, "UserRepository.AddUser should not be called if input validation fails for XSS.");
        }

        [Test]
        public void Submit_WithXssPayloadInEmail_ShouldReturnBadRequestDueToEmailFormat()
        {
            // --- PARTE DE ARRANGE (Preparar) ---
            string username = "safeuser";
            // Un correo electrónico con XSS, pero que también invalida el formato de correo electrónico.
            string xssEmail = "bad<script>alert('XSS');</script>@example.com";

            // Mock UserRepository.
            var mockUserRepository = new Mock<MyApp.Repositories.UserRepository>(MockBehavior.Loose, _mockConfiguration.Object);

            var controllerWithMockRepo = new FormController(_mockConfiguration.Object);
            // Fix for CS1061: Replace 'HuyGetField' with 'GetField' as 'HuyGetField' is not a valid method name.
            var field = typeof(FormController).GetField("_userRepository", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
            field.SetValue(controllerWithMockRepo, mockUserRepository.Object);

            // --- PARTE DE ACT (Actuar) ---
            // Llamamos al Submit del controlador.
            var result = controllerWithMockRepo.Submit(username, xssEmail) as BadRequestObjectResult;

            // --- PARTE DE ASSERT (Verificar) ---
            ClassicAssert.IsNotNull(result, "Expected BadRequestObjectResult for invalid email.");
            ClassicAssert.IsFalse(controllerWithMockRepo.ModelState.IsValid, "Controller ModelState should be invalid.");
            // Aquí, la prueba verifica que el error se debe a "Invalid email format"
            ClassicAssert.That(controllerWithMockRepo.ModelState["email"].Errors[0].ErrorMessage, Does.Contain("Invalid email format."), "Email validation should catch this XSS-like email format.");

            // Verificamos que AddUser NUNCA fue llamado.
            mockUserRepository.Verify(repo => repo.AddUser(
                It.IsAny<string>(),
                It.IsAny<string>()
            ), Times.Never, "UserRepository.AddUser should not be called if email validation fails for XSS.");
        }

        // --- Test Adicional para Envío Exitoso (Comportamiento de API) ---
        [Test]
        public void Submit_ValidInput_ShouldReturnOkResult()
        {
            // --- PARTE DE ARRANGE (Preparar) ---
            string username = "validUser123";
            string email = "valid@example.com";

            // Mock UserRepository:
            // MockBehavior.Strict significa que CUALQUIER llamada a un método del mock que NO HAYA SIDO CONFIGURADA
            // lanzará un error. Esto es útil para asegurarnos de que AddUser sea llamado exactamente
            // como esperamos, y con los argumentos correctos.
            var mockUserRepository = new Mock<MyApp.Repositories.UserRepository>(MockBehavior.Strict, _mockConfiguration.Object);

            // Configurar el mock:
            // Le decimos al mock: "Cuando se llame al método AddUser con este 'username' y 'email' específicos
            // (y cualquier valor para los demás campos), devuelve el valor '100' como ID de usuario".
            mockUserRepository.Setup(repo => repo.AddUser(
                username,                 // Espera este nombre de usuario exacto
                email                   // Espera este correo electrónico exact
            )).Returns(100); // Este es el ID de usuario ficticio que AddUser es simulado para devolver.

            var controllerWithMockRepo = new FormController(_mockConfiguration.Object);
            var field = typeof(FormController).GetField("_userRepository", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
            field.SetValue(controllerWithMockRepo, mockUserRepository.Object);

            // --- PARTE DE ACT (Actuar) ---
            // Llamamos a Submit con entradas válidas y esperamos un OkObjectResult (respuesta HTTP 200 OK).
            var result = controllerWithMockRepo.Submit(username, email) as OkObjectResult;

            ClassicAssert.IsNotNull(result, "Expected OkObjectResult for valid input.");
            ClassicAssert.IsTrue(controllerWithMockRepo.ModelState.IsValid, "Controller ModelState should be valid for valid input.");

            // Assert en el contenido de OkObjectResult:
            // Los controladores API suelen devolver objetos anónimos o DTOs como JSON.
            // Usamos 'dynamic' para acceder fácilmente a sus propiedades.
            var value = result.Value as dynamic;
            ClassicAssert.IsNotNull(value);
            ClassicAssert.AreEqual("Form submitted successfully!", value.Message); // Mensaje de éxito
            ClassicAssert.AreEqual(100, value.UserId);                             // El ID de usuario devuelto por el mock
            // Nota: Para API, el controlador devuelve la entrada cruda para username/email en el JSON de éxito.
            // La codificación HTML generalmente se hace en el lado del cliente *después* de recibir los datos de la API, si se renderizan en HTML.
            ClassicAssert.AreEqual(username, value.SubmittedUsername);
            ClassicAssert.AreEqual(email, value.SubmittedEmail);

            // Verificación de interacción con el mock:
            // Afirmamos que el método AddUser fue llamado exactamente una vez con los parámetros esperados.
            // Esto confirma que el controlador delegó correctamente la creación del usuario al repositorio.
            mockUserRepository.Verify(repo => repo.AddUser(
                username,
                email
            ), Times.Once);
        }
    }
}
