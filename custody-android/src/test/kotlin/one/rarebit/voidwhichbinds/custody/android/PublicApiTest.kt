package one.rarebit.voidwhichbinds.custody.android

import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.util.zip.ZipFile
import kotlin.metadata.ClassKind
import kotlin.metadata.KmClass
import kotlin.metadata.KmClassifier
import kotlin.metadata.KmConstructor
import kotlin.metadata.KmFunction
import kotlin.metadata.KmProperty
import kotlin.metadata.KmType
import kotlin.metadata.KmValueParameter
import kotlin.metadata.Modality
import kotlin.metadata.Visibility
import kotlin.metadata.declaresDefaultValue
import kotlin.metadata.isConst
import kotlin.metadata.isData
import kotlin.metadata.isFunInterface
import kotlin.metadata.isNullable
import kotlin.metadata.isVar
import kotlin.metadata.jvm.KotlinClassMetadata
import kotlin.metadata.jvm.signature
import kotlin.metadata.kind
import kotlin.metadata.modality
import kotlin.metadata.visibility

/**
 * The module's public API, listed from the compiled classes' Kotlin metadata and compared with the
 * checked-in `api/public-api.txt`, so a change to what consumers can see shows up in review. (The
 * binary-compatibility validators do not see this module under AGP 9's built-in Kotlin.)
 *
 * After an intended change: `UPDATE_PUBLIC_API=1 ./gradlew :custody-android:testDebugUnitTest
 * --tests '*PublicApiTest*'`, then review and commit the file.
 */
class PublicApiTest {
    private val golden = File("api/public-api.txt")

    @Test
    fun thePublicApiIsTheCheckedInOne() {
        val actual = publicApi().joinToString("\n", postfix = "\n")
        if (System.getenv("UPDATE_PUBLIC_API") == "1") {
            golden.parentFile.mkdirs()
            golden.writeText(actual)
            return
        }
        val expected = golden.takeIf { it.exists() }?.readText()
        if (expected != actual) {
            val out = File("build/public-api.actual.txt").apply { writeText(actual) }
            fail(
                "custody-android's public API changed. Review ${out.absolutePath} against ${golden.path}; " +
                    "if the change is intended, run with UPDATE_PUBLIC_API=1 and commit the file.\n" +
                    diff(expected.orEmpty().lines(), actual.lines()),
            )
        }
    }

    private fun diff(old: List<String>, new: List<String>): String =
        (old.filter { it !in new }.map { "- $it" } + new.filter { it !in old }.map { "+ $it" }).joinToString("\n")

    private fun publicApi(): List<String> {
        val pkg = DeviceKeyring::class.java.`package`.name
        val lines = mutableListOf<String>()
        for (name in classNames(pkg).sorted()) {
            val cls = Class.forName(name, false, javaClass.classLoader)
            val meta = cls.getAnnotation(Metadata::class.java) ?: continue
            when (val km = KotlinClassMetadata.readLenient(meta)) {
                is KotlinClassMetadata.Class -> if (isPublic(cls, km.kmClass)) lines += describe(cls, km.kmClass)

                is KotlinClassMetadata.FileFacade -> {
                    val members = members(km.kmPackage.functions, km.kmPackage.properties, cls)
                    if (members.isNotEmpty()) lines += listOf("file ${cls.simpleName}") + members
                }

                else -> Unit
            }
        }
        return lines
    }

    /** Public, and so is every class it is nested in. */
    private fun isPublic(cls: Class<*>, km: KmClass): Boolean = km.visibility == Visibility.PUBLIC &&
        cls.enclosingClass.let { outer -> outer == null || kmClassOf(outer)?.let { isPublic(outer, it) } == true }

    private fun kmClassOf(cls: Class<*>): KmClass? = cls.getAnnotation(Metadata::class.java)
        ?.let { (KotlinClassMetadata.readLenient(it) as? KotlinClassMetadata.Class)?.kmClass }

    private fun describe(cls: Class<*>, km: KmClass): List<String> {
        val kind = when (km.kind) {
            ClassKind.INTERFACE -> if (km.isFunInterface) "fun interface" else "interface"

            ClassKind.ENUM_CLASS -> "enum class"

            ClassKind.OBJECT -> "object"

            ClassKind.COMPANION_OBJECT -> "companion object"

            ClassKind.ANNOTATION_CLASS -> "annotation class"

            else -> listOfNotNull(
                km.modality.takeIf { it != Modality.FINAL }?.name?.lowercase(),
                "data".takeIf { km.isData },
                "class",
            ).joinToString(" ")
        }
        val supers = km.supertypes.map(::render).filter { it != "kotlin/Any" }
        val header =
            "$kind ${km.name}" + supers.joinToString(", ", prefix = " : ").takeIf { supers.isNotEmpty() }.orEmpty()
        val ctors = km.constructors.filter { it.visibility == Visibility.PUBLIC }.map { "  ${ctor(it)}" }.sorted()
        val enumEntries = km.kmEnumEntries.map { "  entry ${it.name}" }
        return listOf(header) + ctors + enumEntries + members(km.functions, km.properties, cls)
    }

    private fun ctor(c: KmConstructor) = "constructor(${params(c.valueParameters)})  [${c.signature?.descriptor}]"

    private fun params(ps: List<KmValueParameter>) =
        ps.joinToString { "${it.name}: ${render(it.type)}${if (it.declaresDefaultValue) " = ..." else ""}" }

    /** A Kotlin type as declared: classifier, arguments, and `?` when nullable. */
    private fun render(t: KmType): String {
        val name = when (val c = t.classifier) {
            is KmClassifier.Class -> c.name
            is KmClassifier.TypeAlias -> c.name
            is KmClassifier.TypeParameter -> "T${c.id}"
        }
        val args = t.arguments.joinToString(", ") { a -> a.type?.let(::render) ?: "*" }
        return name + (if (args.isEmpty()) "" else "<$args>") + (if (t.isNullable) "?" else "")
    }

    private fun members(functions: List<KmFunction>, properties: List<KmProperty>, owner: Class<*>): List<String> = (
        functions.filter { it.visibility == Visibility.PUBLIC }.map {
            "  fun ${it.name}(${params(it.valueParameters)}): ${render(it.returnType)}  [${it.signature?.descriptor}]"
        } +
            properties.filter { it.visibility == Visibility.PUBLIC }.map {
                val keyword = if (it.isConst) {
                    "const val"
                } else if (it.isVar) {
                    "var"
                } else {
                    "val"
                }
                val value = if (it.isConst) " = ${constValue(owner, it.name)}" else ""
                "  $keyword ${it.name}: ${render(it.returnType)}$value"
            }
        ).sorted()

    /** A const's value: on its own class, or (for a companion's) on the class that holds the companion. */
    private fun constValue(owner: Class<*>, name: String): String =
        listOfNotNull(owner, owner.enclosingClass).firstNotNullOfOrNull { c ->
            runCatching { c.getDeclaredField(name).apply { isAccessible = true }.get(null) }.getOrNull()
        }.let { if (it is String) "\"$it\"" else it.toString() }

    /** Every class in [pkg] among the module's compiled classes (a directory or a jar). */
    private fun classNames(pkg: String): List<String> {
        val root = File(DeviceKeyring::class.java.protectionDomain.codeSource.location.toURI())
        val prefix = pkg.replace('.', '/') + "/"
        val entries = if (root.isDirectory) {
            root.walkTopDown().filter { it.isFile }.map { it.relativeTo(root).invariantSeparatorsPath }.toList()
        } else {
            ZipFile(root).use { zip -> zip.entries().toList().map { it.name } }
        }
        return entries.filter { it.startsWith(prefix) && it.endsWith(".class") && '/' !in it.removePrefix(prefix) }
            .map { it.removeSuffix(".class").replace('/', '.') }
    }
}
