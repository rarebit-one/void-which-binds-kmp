package one.rarebit.voidwhichbinds.custody.android

import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.util.zip.ZipFile
import kotlin.metadata.KmClass
import kotlin.metadata.KmClassifier
import kotlin.metadata.KmConstructor
import kotlin.metadata.KmFunction
import kotlin.metadata.KmProperty
import kotlin.metadata.Visibility
import kotlin.metadata.jvm.KotlinClassMetadata
import kotlin.metadata.jvm.getterSignature
import kotlin.metadata.jvm.signature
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
                is KotlinClassMetadata.Class -> if (isPublic(cls, km.kmClass)) lines += describe(km.kmClass)

                is KotlinClassMetadata.FileFacade -> {
                    val members = members(km.kmPackage.functions, km.kmPackage.properties)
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

    private fun describe(km: KmClass): List<String> {
        val header = "class ${km.name.replace('/', '.')}" +
            km.supertypes.mapNotNull { (it.classifier as? KmClassifier.Class)?.name?.replace('/', '.') }
                .filter { it != "kotlin.Any" }.joinToString(", ", prefix = " : ").removeSuffix(" : ")
        val ctors = km.constructors.filter { it.visibility == Visibility.PUBLIC }.map { "  ${ctor(it)}" }.sorted()
        val enumEntries = km.kmEnumEntries.map { "  entry ${it.name}" }
        return listOf(header) + ctors + enumEntries + members(km.functions, km.properties)
    }

    private fun ctor(c: KmConstructor) = "constructor ${c.signature?.descriptor}"

    private fun members(functions: List<KmFunction>, properties: List<KmProperty>): List<String> = (
        functions.filter {
            it.visibility == Visibility.PUBLIC
        }.map { "  fun ${it.name}${it.signature?.descriptor}" } +
            properties.filter {
                it.visibility == Visibility.PUBLIC
            }.map { "  val ${it.name} ${it.getterSignature?.descriptor}" }
        ).sorted()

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
