const { createCanvas } = require('@napi-rs/canvas');

let pdfjsPromise = null;

const getPdfJs = async () => {
  if (!pdfjsPromise) {
    pdfjsPromise = import('pdfjs-dist/legacy/build/pdf.mjs');
  }
  return pdfjsPromise;
};

class NodeCanvasFactory {
  _createCanvas(width, height) {
    return createCanvas(Math.max(1, Math.ceil(width)), Math.max(1, Math.ceil(height)));
  }

  getNoAlphaContext(canvas) {
    return canvas.getContext('2d', { alpha: false });
  }

  create(width, height) {
    const canvas = this._createCanvas(width, height);
    const context = canvas.getContext('2d');
    return { canvas, context };
  }

  reset(canvasAndContext, width, height) {
    canvasAndContext.canvas.width = Math.max(1, Math.ceil(width));
    canvasAndContext.canvas.height = Math.max(1, Math.ceil(height));
  }

  destroy(canvasAndContext) {
    canvasAndContext.canvas.width = 0;
    canvasAndContext.canvas.height = 0;
    canvasAndContext.canvas = null;
    canvasAndContext.context = null;
  }
}

const previewError = (message, statusCode = 400) => {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
};

const createPreviewService = (options = {}) => {
  const { renderScale = 1.5 } = options;

  const openPdfDocument = async (buffer) => {
    const pdfjs = await getPdfJs();
    const loadingTask = pdfjs.getDocument({
      data: new Uint8Array(buffer),
      isEvalSupported: false,
      useSystemFonts: false,
      disableFontFace: true,
      verbosity: 0,
      CanvasFactory: NodeCanvasFactory,
    });

    try {
      const pdfDoc = await loadingTask.promise;
      return { pdfDoc, loadingTask };
    } catch (error) {
      await loadingTask.destroy().catch(() => {});
      const err = previewError('Unable to render PDF preview for this document.', 422);
      err.cause = error;
      throw err;
    }
  };

  const getPdfPageCount = async (buffer) => {
    const { pdfDoc, loadingTask } = await openPdfDocument(buffer);
    try {
      return pdfDoc.numPages;
    } finally {
      await loadingTask.destroy().catch(() => {});
    }
  };

  const renderPdfPagePng = async (buffer, pageNumber) => {
    const { pdfDoc, loadingTask } = await openPdfDocument(buffer);
    try {
      if (!Number.isInteger(pageNumber) || pageNumber < 1 || pageNumber > pdfDoc.numPages) {
        throw previewError('Requested preview page does not exist.', 404);
      }

      const page = await pdfDoc.getPage(pageNumber);
      const viewport = page.getViewport({ scale: renderScale });
      const canvasFactory = new NodeCanvasFactory();
      const canvasAndContext = canvasFactory.create(viewport.width, viewport.height);

      try {
        await page.render({
          canvasContext: canvasAndContext.context,
          viewport,
          canvasFactory,
        }).promise;

        return canvasAndContext.canvas.toBuffer('image/png');
      } finally {
        canvasFactory.destroy(canvasAndContext);
      }
    } finally {
      await loadingTask.destroy().catch(() => {});
    }
  };

  const buildPreviewDescriptor = async ({ document, buffer, access }) => {
    const base = {
      documentId: document.id,
      originalName: document.originalName,
      mimeType: document.mimeType,
      permission: access.permission,
      canDownload: access.canDownload,
    };

    if (document.mimeType === 'text/plain') {
      return {
        ...base,
        mode: 'text',
        pageCount: 1,
        content: buffer.toString('utf8'),
      };
    }

    if (document.mimeType === 'image/png' || document.mimeType === 'image/jpeg') {
      return {
        ...base,
        mode: 'images',
        pageCount: 1,
      };
    }

    if (document.mimeType === 'application/pdf') {
      const pageCount = await getPdfPageCount(buffer);
      return {
        ...base,
        mode: 'images',
        pageCount,
      };
    }

    throw previewError('Preview is not supported for this document type.', 415);
  };

  const renderPreviewPage = async ({ document, buffer, pageNumber }) => {
    if (!Number.isInteger(pageNumber) || pageNumber < 1) {
      throw previewError('Invalid preview page number.', 400);
    }

    if (document.mimeType === 'application/pdf') {
      const pngBuffer = await renderPdfPagePng(buffer, pageNumber);
      return {
        contentType: 'image/png',
        buffer: pngBuffer,
      };
    }

    if (document.mimeType === 'image/png' || document.mimeType === 'image/jpeg') {
      if (pageNumber !== 1) {
        throw previewError('Requested preview page does not exist.', 404);
      }
      return {
        contentType: document.mimeType,
        buffer,
      };
    }

    throw previewError('Image page preview is not available for plain text documents.', 400);
  };

  return {
    getPdfPageCount,
    renderPdfPagePng,
    buildPreviewDescriptor,
    renderPreviewPage,
  };
};

module.exports = { createPreviewService };
