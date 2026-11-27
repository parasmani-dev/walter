function npmPurl(name, version) {
  return 'pkg:npm/' + name.split('/').map(encodeURIComponent).join('/') + '@' + encodeURIComponent(version);
}

export function toCycloneDx(report) {
  const { scanMetadata, lockedDependencies } = report;
  const revision = scanMetadata.commitSha ?? scanMetadata.snapshotId;
  const root = 'walter-snapshot-' + scanMetadata.snapshotId;
  const aggregate = { COMPLETE:'complete', INCOMPLETE:'incomplete', NO_LOCKFILE:'unknown' }[lockedDependencies.status];
  const components = lockedDependencies.components.map(({ name, version, paths }) => {
    const purl = npmPurl(name, version);
    const [scope, scopedName] = name.split('/');
    return {
      type: 'library', 'bom-ref': purl, name: scopedName ?? scope, version, purl,
      ...(scopedName ? {group:scope} : {}),
      properties: paths.map(path => ({ name: 'walter:lockfile', value: path }))
    };
  });
  return {
    $schema: 'https://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
    metadata: {
      timestamp: scanMetadata.timestamp,
      component: { type: 'application', 'bom-ref': root,
        name: scanMetadata.repositoryUrl.split(/[\\/]/).at(-1), version: revision },
      properties: [
        { name: 'walter:coverage', value: lockedDependencies.status },
        { name: 'walter:scope', value: 'Supported npm ecosystem registry packages represented in repository lockfiles' },
        ...lockedDependencies.issues.map(({ filePath, reasons }) =>
          ({ name: 'walter:coverage-gap', value: filePath + ' · ' + reasons.join(' ') }))
      ]
    },
    components: components.sort((a,b) => a.purl.localeCompare(b.purl)),
    compositions: [{ aggregate, assemblies: [root] }]
  };
}
